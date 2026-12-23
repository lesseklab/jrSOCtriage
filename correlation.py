"""
correlation.py - alert correlation (design: v1.2-correlation.md)

Alerts that pass dedup on one host inside a window are looked at together in
one extra LLM call, which ships its own record. It never changes the records
or verdicts of the alerts in it, and it is given nothing from their triage.

How it fits the pipeline:
  - Grouping happens in dedup.is_duplicate, under the lock every alert already
    takes, on the pass path only. No new lock on the per-alert path.
  - Each member's own worker reports once whether it is eligible (passed the
    rules engine) or dropped: one attribute write of a final value, no lock.
  - One correlator thread ticks once a second, collects closed groups and
    starts a thread per correlation, up to what the worker ceiling leaves.
    Groups past that wait; none are dropped.
"""
import logging
import re
import threading
import time
from collections import deque

import dedup

logger = logging.getLogger(__name__)

ELIGIBLE_WAIT_S = 24.0    # longest wait for every member's result (Kevin)
_POLL_S = 0.25
_TICK_S = 1.0

RELATIONS = ("SAME ACTIVITY BENIGN", "SAME ACTIVITY SUSPICIOUS", "RELATED BENIGN",
             "RELATED SUSPICIOUS", "INSUFFICIENT EVIDENCE", "UNRELATED")


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

def _int(raw, default, lo):
    try:
        v = int(raw)
    except (TypeError, ValueError):
        return default
    return v if v >= lo else default


def settings(config):
    """jrsoc_correlation with defaults filled in; bad values use the default."""
    c = config.get("jrsoc_correlation")
    c = c if isinstance(c, dict) else {}
    return {
        "enabled": c.get("enabled") is True,
        "window": _int(c.get("window_seconds"), 60, 1),
        "cap": 0 if c.get("max_alerts_unlimited") is True else _int(c.get("max_alerts"), 4, 2),
        "min_level": _int(c.get("min_rule_level"), 0, 0),
        "strip": c.get("strip_redundant_fields") is not False,
        "ceiling": _int(c.get("max_total_workers"), 260, 1),
    }


def worker_room(config):
    """Correlation threads allowed: total ceiling - (Max Workers + burst)."""
    try:
        used = max(1, int((config.get("processing") or {}).get("max_workers", 1)))
    except (TypeError, ValueError):
        used = 1
    if (config.get("qos") or {}).get("burst_mode") is True:
        from burst import compute_capacity
        used += compute_capacity(config)["capacity"]
    return max(0, settings(config)["ceiling"] - used), used


def clean_rules(raw):
    """correlation_rules from rules.json -> [(ids, hosts)]; bad entries are
    logged and skipped."""
    out = []
    for i, r in enumerate(raw if isinstance(raw, list) else [], 1):
        ids = r.get("rule_ids") if isinstance(r, dict) else None
        hosts = r.get("hosts", []) if isinstance(r, dict) else None
        if not isinstance(ids, list) or not ids or not isinstance(hosts, list):
            logger.warning(f"rules.json correlation rule {i} is malformed, skipped")
            continue
        out.append((frozenset(str(x).strip() for x in ids),
                    frozenset(str(h).strip().lower() for h in hosts if str(h).strip())))
    return out


def apply_rules(members, host, rules):
    """Take out the alerts matched by a correlation rule. Every rule is checked
    against the whole group first, so their order doesn't matter. One ID: that
    rule always comes out. Two or more: only when at least two different ones
    are present. "86601" alone means every Suricata signature."""
    def listed(m, ids):
        key = str(m.result["enrichment"].get("rule_key") or m.result["enrichment"].get("gl2_rule_id") or "")
        return key if key in ids else (key.split(":", 1)[0] if key.split(":", 1)[0] in ids else None)

    gone = set()
    for ids, hosts in rules:
        if hosts and host.lower() not in hosts:
            continue
        hit = [(m, listed(m, ids)) for m in members]
        hit = [(m, k) for m, k in hit if k]
        if len({k for _, k in hit}) >= min(2, len(ids)):
            gone.update(id(m) for m, _ in hit)
    return [m for m in members if id(m) not in gone]


# ---------------------------------------------------------------------------
# Reply parser
# ---------------------------------------------------------------------------

_LABEL_RE = r"(SAME[\s_-]+ACTIVITY[\s_-]+(?:BENIGN|SUSPICIOUS)|RELATED[\s_-]+(?:BENIGN|SUSPICIOUS)|INSUFFICIENT[\s_-]+EVIDENCE|UNRELATED)"


def parse_reply(text, n):
    """The triage fields (parsed by parse_llm_response) plus relation, linked
    (alert numbers 1..n) and other. RELATIONSHIP, VERDICT and CONFIDENCE are
    required; anything wrong with the rest is not a failure."""
    from llm_caller import parse_llm_response
    text = (text or "").replace("**", "")
    r = parse_llm_response(text)
    r["relation"], r["linked"], r["other"] = None, [], None
    if r["verdict"] == "FAILED":       # call_llm's own: no endpoint answered
        r["summary"] = "Correlation could not get an answer from any LLM endpoint."
        r["missing_info"] = "Review the alerts in gl2_corr_members together, by hand."
        return r
    m = re.search(r"^\W*RELATIONSHIP\s*:\s*\[?\s*" + _LABEL_RE, text, re.I | re.M)
    if m:
        r["relation"] = re.sub(r"[\s_-]+", "_", m.group(1).upper())
    m = re.search(r"^\W*LINKED ALERTS\s*:(.*)$", text, re.I | re.M)
    if m:
        r["linked"] = sorted({int(x) for x in re.findall(r"\d+", m.group(1)) if 1 <= int(x) <= n})
    m = re.search(r"^\W*OTHER RELATIONSHIPS\s*:(.*?)(?=^\W*VERDICT\s*:)", text, re.I | re.M | re.S)
    if m and m.group(1).strip() and not re.match(r"none\b", m.group(1).strip(), re.I):
        r["other"] = m.group(1).strip()
    missing = [k for k, v in (("RELATIONSHIP", r["relation"]), ("VERDICT", r["verdict"]),
                              ("CONFIDENCE", r["confidence"])) if not v]
    if missing:
        logger.warning(f"Correlation reply could not be parsed (no {', '.join(missing)}): {text[:200]!r}")
        r.update(verdict="FAILED", confidence="HIGH",
                 summary="The correlation reply could not be parsed.",
                 reasoning=f"Missing from the reply: {', '.join(missing)}. The first 200 characters are in the log.",
                 missing_info="Review the alerts in gl2_corr_members together, by hand.")
    return r


def email_kind(reply, config):
    """"notify", "note" or False. A SUSPICIOUS label is always emailed, whatever
    the verdict and confidence (Kevin); the rest follows the triage rule."""
    from llm_caller import should_email
    if (reply["relation"] or "").endswith("SUSPICIOUS"):
        return "notify"
    return should_email(reply, config)


# ---------------------------------------------------------------------------
# Correlator
# ---------------------------------------------------------------------------

class Correlator:
    """Owns the correlation threads. All its state is touched by its own
    thread only, so it needs no lock."""

    def __init__(self, config, hosts_data, rules, correlation_rules):
        self.config, self.hosts_data, self.rules = config, hosts_data, rules
        self.set = settings(config)
        self.room, self.used = worker_room(config)
        self.corr_rules = clean_rules(correlation_rules)
        self._waiting = deque()
        self._live = []
        self._stop = threading.Event()

    def start(self):
        """Turn grouping on and start. False (and grouping stays off) when it
        is switched off or there is no room for a single correlation."""
        s = self.set
        if not s["enabled"]:
            logger.info("Correlation      : off")
            return False
        if not self.config.get("llm", {}).get("enabled", False):
            logger.warning("Correlation is on but LLM triage is off: correlation will not run")
            return False
        if self.room < 1:
            logger.warning(f"Correlation is on but has no workers: Max Workers + burst = {self.used} already "
                           f"reach the total worker ceiling ({s['ceiling']}). Correlation will not run. Raise the "
                           f"ceiling or lower the other two.")
            return False
        from llm_caller import get_correlation_endpoints
        eps = ", ".join(e.get("name", "?") for e in get_correlation_endpoints(self.config)) or "the normal endpoints"
        logger.info(f"Correlation      : on - window {s['window']} s, max {s['cap'] or 'unlimited'} alerts, "
                    f"min level {s['min_level']}, up to {self.room} workers, LLM: {eps}, "
                    f"{len(self.corr_rules)} correlation rule(s)")
        dedup.corr_configure(s["window"], s["cap"], s["min_level"])
        threading.Thread(target=self._run, name="jrsoc-correlator", daemon=True).start()
        return True

    def stop(self):
        """Open and waiting groups are lost on a stop, like dedup's windows."""
        dedup.corr_configure(None)
        self._stop.set()

    def _run(self):
        backlog_noted = False
        while not self._stop.wait(_TICK_S):
            try:
                self._waiting.extend(g for g in dedup.corr_collect() if len(g.members) >= 2)
                self._live = [t for t in self._live if t.is_alive()]
                while self._waiting and len(self._live) < self.room:
                    g = self._waiting.popleft()
                    t = threading.Thread(target=self._one, args=(g,), name="jrsoc-corr", daemon=True)
                    t.start()
                    self._live.append(t)
                if bool(self._waiting) != backlog_noted:
                    backlog_noted = bool(self._waiting)
                    if backlog_noted:
                        logger.warning(f"Correlation is behind: {len(self._waiting)} group(s) waiting for one of "
                                       f"{self.room} workers. None are dropped.")
                    else:
                        logger.info("Correlation has caught up")
            except Exception as e:
                logger.error(f"Correlator tick failed: {e}")

    def _one(self, group):
        try:
            self.correlate(group)
        except Exception as e:
            logger.error(f"Correlation {group.id} on {group.host} failed: {e}")

    def correlate(self, group):
        """One closed group, start to finish. Runs in its own thread."""
        started = time.time()
        members = list(group.members)       # closed: nothing joins any more
        give_up = time.monotonic() + ELIGIBLE_WAIT_S
        while any(m.result is None for m in members) and time.monotonic() < give_up:
            time.sleep(_POLL_S)
        # Read each result once: a member with none yet counts as dropped.
        members = [m for m in members if isinstance(m.result, dict)]
        if len(members) < 2:
            return None
        kept = apply_rules(members, group.host, self.corr_rules)
        if len(kept) < 2:
            logger.info(f"Correlation {group.id} on {group.host} stopped by a correlation rule "
                        f"({len(members)} alerts, {len(kept)} left)")
            return None
        kept.sort(key=lambda m: str(m.result["alert"].get("timestamp", "")))

        from gelf_shipper import ship_correlation
        from llm_caller import call_llm
        from prompt_builder import build_correlation_prompt
        prompt = build_correlation_prompt([m.result for m in kept], group.host, self.hosts_data,
                                          self.config, self.rules, strip=self.set["strip"])
        text, endpoint, model, anonymized, anon_prompt = call_llm(
            prompt, self.config, raw_config=self.config, route="correlation")
        reply = parse_reply(text, len(kept))

        mode = self.config.get("logging", {}).get("prompt_log_mode", "anonymized")
        shown = None if mode == "none" else prompt if mode == "deanonymized" else (anon_prompt or prompt)
        ids = [str(m.result["alert"].get("id", "N/A")) for m in kept]
        took = time.time() - group.closed_at
        record = {
            "gl2_corr_id": group.id, "gl2_corr_verdict": reply["verdict"], "gl2_corr_confidence": reply["confidence"],
            "gl2_corr_relation": reply["relation"], "gl2_corr_linked": ",".join(ids[i - 1] for i in reply["linked"]),
            "gl2_corr_other": reply["other"], "gl2_corr_members": ",".join(ids), "gl2_corr_count": len(kept),
            "gl2_corr_rules": ",".join(str(m.result["enrichment"].get("rule_key") or
                                       m.result["enrichment"].get("gl2_rule_id")) for m in kept),
            "gl2_corr_summary": reply["summary"], "gl2_corr_reasoning": reply["reasoning"],
            "gl2_corr_missing": reply["missing_info"], "gl2_corr_endpoint": endpoint, "gl2_corr_model": model,
            "gl2_corr_process_time_s": round(took, 3),
        }
        sent = ship_correlation(record, kept[-1].result["alert"], group.host, self.config, prompt=shown)
        # Never the text "process_time_s=" or "Triage:": those lines are counted as triage.
        logger.info(f"Correlated: {group.host} {len(kept)} alerts | {reply['relation'] or '-'} | "
                    f"{reply['verdict']} / {reply['confidence']} | id={group.id} took={took:.1f}s "
                    f"waited={started - group.closed_at:.1f}s{'' if sent else ' (not shipped to Graylog)'}")

        # In this correlation's own thread: a slow mail server holds up no alert.
        kind = email_kind(reply, self.config)
        if kind:
            from email_sender import send_correlation_email
            if send_correlation_email(kind, record, [m.result["alert"] for m in kept], reply["linked"], group.host,
                                      self.config, prompt=prompt):
                logger.info(f"Email sent (correlation, {kind}): {group.host} id={group.id}")
        return record
