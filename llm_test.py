#!/usr/bin/env python3
"""
jrSOCtriage - LLM endpoint test (v1.2)

Run by the web interface's "Test endpoint" button. Sends ONE synthetic alert
to ONE endpoint through llm_caller's own call path (_call_endpoint - the
same request builders, retries and parsing the pipeline uses), and prints a
JSON report on stdout: one plain-language result per check, the request
sent and the response received (API key removed), tokens and the parsed
verdict.

WHY A SEPARATE PROCESS: the interface runs in a venv without the pipeline's
dependencies (requests); every interface shell-out uses /usr/bin/python3,
the pipeline's interpreter (item23_findings.md). Kevin, 2026-12-16: "if
were shelling out, verify sec."

SECURITY:
  - Input arrives on stdin as JSON, never in argv (argv is visible to every
    user in ps and /proc/<pid>/cmdline) and never in environment variables.
  - Every value is validated before use (type from a fixed set, URL scheme
    http/https only, length limits).
  - The API key is removed from everything printed: request headers, body,
    response headers and body, error text, log lines. The interface strips
    it again before answering the browser (Kevin: "the api key needs to be
    stripped before returning to the terminal window").
  - Side-effect free: no config.json read or write, no database, no ingest
    position, no pipeline pools or workers. The prompt is synthetic, so no
    lab data leaves the box and anonymization doesn't apply.
  - One small billed call per run (the interface asks for a TOTP code first:
    Kevin, "Add enter totp because requests cost money.").

Usage (the interface does this; for a manual run, pipe the JSON in):
  echo '{"endpoint": {...}}' | /usr/bin/python3 llm_test.py
"""

import io
import json
import logging
import re
import sys
import time

TYPES = ("anthropic", "openai", "gemini", "llamacpp", "ollama")
LOCAL = ("llamacpp", "ollama")
MAX_BODY_SHOWN = 8000
REMOVED = "[API key removed]"

SYNTHETIC_PROMPT = """You are triaging a security alert for a small company's SOC.
This is a TEST ALERT sent by the jrSOCtriage endpoint test; the data is made up.

ALERT
  Rule: 5710 (level 5) - sshd: Attempt to login using a non-existent user
  Host: test-host-01 (Linux web server)
  Source IP: 203.0.113.7 (documentation range)
  Count: 3 attempts in 2 minutes

Respond in exactly this format:
VERDICT: NOTIFY, NOTE or SUPPRESS
CONFIDENCE: HIGH, MEDIUM or LOW
SUMMARY: one sentence
REASONING: two or three sentences
MISSING INFO: what an analyst should check next
"""


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def _str(v, limit, field, allow_empty=True):
    if v is None:
        v = ""
    if not isinstance(v, str):
        raise ValueError(f"{field} must be text")
    v = v.strip()
    if len(v) > limit:
        raise ValueError(f"{field} is longer than {limit} characters")
    if any(ord(c) < 32 for c in v):
        raise ValueError(f"{field} contains control characters")
    if not v and not allow_empty:
        raise ValueError(f"{field} is empty")
    return v


def validate(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get("endpoint"), dict):
        raise ValueError("input must be {\"endpoint\": {...}}")
    e = raw["endpoint"]
    t = _str(e.get("type"), 20, "type", allow_empty=False).lower()
    if t not in TYPES:
        raise ValueError(f"type must be one of {', '.join(TYPES)}")
    ep = {
        "name": _str(e.get("name") or "test", 100, "name") or "test",
        "type": t,
        "model": _str(e.get("model"), 200, "model", allow_empty=False),
    }
    try:
        timeout = int(e.get("timeout_seconds", 60))
    except (TypeError, ValueError):
        raise ValueError("timeout_seconds must be a whole number")
    if not 5 <= timeout <= 300:
        raise ValueError("timeout_seconds must be 5 to 300")
    ep["timeout_seconds"] = timeout
    url = _str(e.get("url"), 500, "url")
    if url:
        if not re.match(r"^https?://[^\s/]+", url, re.I):
            raise ValueError("url must start with http:// or https://")
        ep["url"] = url
    elif t in LOCAL:
        raise ValueError("url is empty")
    if t not in LOCAL:
        ep["api_key"] = _str(e.get("api_key"), 500, "API key", allow_empty=False)
    th = e.get("thinking")
    if th is not None:
        th = _str(th, 20, "thinking").lower()
        if th not in ("adaptive", "disabled", "between_tools"):
            raise ValueError("thinking must be adaptive, disabled or between_tools")
        ep["thinking"] = th
    ef = e.get("effort")
    if ef is not None:
        ef = _str(ef, 10, "effort").lower()
        if ef not in ("low", "medium", "high", "xhigh", "max"):
            raise ValueError("effort must be low, medium, high, xhigh or max")
        ep["effort"] = ef
    if e.get("new_model") is True:
        ep["new_model"] = True
    if t == "ollama":
        ep["keep_alive"] = -1
    ep["max_concurrent"] = 1
    return ep


# ---------------------------------------------------------------------------
# Key stripping
# ---------------------------------------------------------------------------

def make_stripper(key):
    key = key or ""
    def strip(obj):
        if isinstance(obj, str):
            return obj.replace(key, REMOVED) if len(key) >= 8 else obj
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if isinstance(k, str) and k.lower() in ("authorization", "x-api-key", "x-goog-api-key", "api-key"):
                    out[k] = REMOVED
                else:
                    out[strip(k)] = strip(v)
            return out
        if isinstance(obj, (list, tuple)):
            return [strip(v) for v in obj]
        return obj
    return strip


# ---------------------------------------------------------------------------
# Recording session: wraps a fresh requests.Session so llm_caller's own call
# path runs unchanged while we keep a copy of what went out and came back.
# ---------------------------------------------------------------------------

class Recorder:
    def __init__(self, session):
        self._s = session
        self.calls = []

    def post(self, url, **kw):
        rec = {"url": url, "headers": dict(kw.get("headers") or {}),
               "body": kw.get("json"), "status": None, "resp_headers": {},
               "resp_text": None, "error": None}
        self.calls.append(rec)
        try:
            r = self._s.post(url, **kw)
        except Exception as ex:
            rec["error"] = f"{type(ex).__name__}: {ex}"
            raise
        rec["status"] = r.status_code
        rec["resp_headers"] = dict(r.headers or {})
        rec["resp_text"] = r.text
        return r


def _provider_message(text):
    """The provider's own error message from a JSON error body, if any."""
    try:
        d = json.loads(text or "")
    except (ValueError, TypeError):
        return (text or "").strip()[:300]
    err = d.get("error") if isinstance(d, dict) else None
    if isinstance(err, dict):
        return str(err.get("message") or err)[:300]
    if isinstance(err, str):
        return err[:300]
    return (text or "").strip()[:300]


def _tokens(ep_type, data):
    """(output tokens, thinking amount, unit) from a successful response."""
    try:
        if ep_type == "anthropic":
            u = data.get("usage") or {}
            return u.get("output_tokens"), (u.get("output_tokens_details") or {}).get("thinking_tokens", 0), "tokens"
        if ep_type == "openai":
            u = data.get("usage") or {}
            return u.get("completion_tokens"), (u.get("completion_tokens_details") or {}).get("reasoning_tokens", 0), "tokens"
        if ep_type == "llamacpp":
            msg = (data.get("choices") or [{}])[0].get("message") or {}
            return (data.get("usage") or {}).get("completion_tokens"), len(msg.get("reasoning_content") or ""), "characters"
        if ep_type == "ollama":
            return data.get("eval_count"), len(data.get("thinking") or ""), "characters"
        if ep_type == "gemini":
            u = data.get("usageMetadata") or {}
            return u.get("candidatesTokenCount"), u.get("thoughtsTokenCount", 0), "tokens"
    except (AttributeError, IndexError, TypeError):
        pass
    return None, None, None


def run(ep):
    import requests
    import http_session
    import llm_caller
    import model_support

    # Capture llm_caller's log lines (never printed to stderr).
    buf = io.StringIO()
    h = logging.StreamHandler(buf)
    h.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    root = logging.getLogger()
    for old in list(root.handlers):
        root.removeHandler(old)
    root.addHandler(h)
    root.setLevel(logging.INFO)

    rec = Recorder(requests.Session())
    http_session.get_session = lambda name: rec   # llm_caller._http() -> rec

    resolved = model_support.resolve(ep["type"], ep["model"], ep)
    checks = []
    def check(name, status, detail=""):
        checks.append({"name": name, "status": status, "detail": detail})

    t0 = time.monotonic()
    text = llm_caller._call_endpoint(SYNTHETIC_PROMPT, ep, config=None)[0]
    elapsed = round(time.monotonic() - t0, 2)
    reason = llm_caller._last_failure_reasons.get(ep["name"], "")
    last = rec.calls[-1] if rec.calls else None
    status = last["status"] if last else None
    local = ep["type"] in LOCAL
    where = ep.get("url") or {"anthropic": "api.anthropic.com", "openai": "api.openai.com",
                              "gemini": "generativelanguage.googleapis.com"}.get(ep["type"], "")

    # The settings this test actually used, after validation - shown first in
    # the result so they can be compared with the card (Kevin, 2026-12-17:
    # "Test should list the settings it's testing incase it differes from
    # entered."). Never includes the API key.
    tested = {
        "name": ep["name"],
        "type": ep["type"],
        "model": ep["model"],
        "endpoint": where,
        "timeout_seconds": ep["timeout_seconds"],
        "thinking": ep.get("thinking") or "not set (jrSOCtriage default for this model)",
        "new_model": bool(ep.get("new_model")) or ep["type"] in LOCAL,
    }
    if ep.get("effort"):
        tested["effort"] = ep["effort"]
    result = {"tested": tested,
              "ok": False, "elapsed_s": elapsed, "verdict": None, "confidence": None,
              "out_tokens": None, "thinking_amount": None, "thinking_unit": None,
              "thinking": {"sent": resolved["sent"], "fields": {k: v for k, v in resolved["fields"].items()},
                           "notes": resolved["notes"]},
              "checks": checks}

    err = (last or {}).get("error") or ""
    if last is None or status is None:
        # llm_caller reports a connect timeout and a read timeout with the
        # same "timeout" reason; the recorded exception type tells them apart
        # (requests: ConnectTimeout = no TCP connection, ReadTimeout =
        # connected, no answer). Found 2026-12-17: a connect timeout was
        # reported as "Connected".
        if err.startswith("ConnectTimeout"):
            check("Connection", "fail",
                  f"Couldn't connect to {where} within {ep['timeout_seconds']} s - no reply from the host. "
                  f"The machine may be off or asleep, a firewall may be dropping the traffic, or the "
                  f"address is wrong."
                  + (f" Check that {'llama.cpp' if ep['type'] == 'llamacpp' else 'Ollama'} is running "
                     f"and reachable from this server." if local else ""))
        elif "timeout" in reason:
            check("Connection", "ok", f"Connected to {where}.")
            check("Time", "fail", f"No answer within {ep['timeout_seconds']} s. The endpoint is slow or "
                                  f"overloaded - raise the timeout or check the server.")
        elif "connection failed" in reason or (last and last.get("error")):
            msg = (f"Connection refused or unreachable - is {'llama.cpp' if ep['type'] == 'llamacpp' else 'Ollama'} "
                   f"running at {where}?" if local else
                   f"Can't reach {where} - check DNS, the network, or a proxy.")
            check("Connection", "fail", msg)
        else:
            check("Connection", "fail", reason or "The request was not sent.")
    else:
        check("Connection", "ok", f"Connected to {where}.")
        pm = _provider_message(last["resp_text"])
        if status in (401, 403):
            check("Authentication", "fail", f"HTTP {status}: API key rejected - check the key. Provider says: {pm}")
        elif status == 404:
            sug = model_support.suggestions(ep["type"], ep["model"])
            check("Authentication", "ok")
            check("Model", "fail", f"HTTP 404: model not found - check the spelling. Provider says: {pm}"
                                   + (f" Did you mean {sug[0]}?" if sug else ""))
        elif status == 429 or (status in (400, 402) and re.search(r"credit|billing|quota|balance", pm, re.I)):
            check("Authentication", "ok")
            check("Account", "fail", f"HTTP {status}: rate-limited or out of credit. Provider says: {pm}")
        elif status == 400 or status == 422:
            named = [p for p in ("thinking", "reasoning_effort", "temperature", "max_tokens",
                                 "max_completion_tokens", "chat_template_kwargs", "think", "effort", "model")
                     if re.search(r"\b" + re.escape(p) + r"\b", pm, re.I)]
            check("Authentication", "ok")
            check("Model", "ok")
            check("Request settings", "fail",
                  f"HTTP {status}: the provider rejected a setting"
                  + (f" ({', '.join(named)})" if named else "")
                  + (". With \"New model\" ticked this was sent exactly as chosen." if ep.get("new_model") else "")
                  + f" Provider says: {pm}")
        elif status != 200:
            check("Authentication", "ok")
            check("Provider", "fail", f"HTTP {status}: the provider returned an error. Provider says: {pm}")
        else:
            check("Authentication", "ok")
            check("Model", "ok")
            check("Request settings", "ok")
            try:
                data = json.loads(last["resp_text"] or "")
            except (ValueError, TypeError):
                data = {}
            out_t, think_amt, unit = _tokens(ep["type"], data)
            result.update(out_tokens=out_t, thinking_amount=think_amt, thinking_unit=unit)
            if "timeout" in reason:
                check("Time", "fail", f"No answer within {ep['timeout_seconds']} s.")
            else:
                check("Time", "ok", f"Answered in {elapsed} s.")
            if not text:
                check("Response format", "fail", f"The model answered but jrSOCtriage found no text. {reason}")
            else:
                parsed = llm_caller.parse_llm_response(text)
                if parsed.get("verdict"):
                    result.update(verdict=parsed["verdict"], confidence=parsed.get("confidence"))
                    check("Response format", "ok", f"VERDICT: {parsed['verdict']} / CONFIDENCE: {parsed.get('confidence')}")
                else:
                    check("Response format", "fail", "The model answered but not in jrSOCtriage's format. "
                                                     f"First 200 characters: {text[:200]}")
            if resolved["sent"] == "off":
                if think_amt:
                    check("Thinking off", "warn", f"Off was sent and accepted, but the model still reasoned "
                                                  f"({think_amt} {unit}).")
                else:
                    check("Thinking off", "ok", f"Off was sent; the model reported 0 thinking {unit or 'tokens'}.")
            result["ok"] = all(c["status"] != "fail" for c in checks)

    if last is not None:
        body = last["body"]
        result["request"] = {"method": "POST", "url": last["url"], "headers": last["headers"], "body": body}
        rt = last["resp_text"]
        if rt is not None and len(rt) > MAX_BODY_SHOWN:
            rt = rt[:MAX_BODY_SHOWN] + f"\n... ({len(last['resp_text']) - MAX_BODY_SHOWN} more characters not shown)"
        result["response"] = {"status": last["status"], "headers": last["resp_headers"],
                              "body": rt, "error": last["error"]}
        if len(rec.calls) > 1:
            result["retries"] = len(rec.calls) - 1
    result["log"] = [ln for ln in buf.getvalue().splitlines() if ln.strip()][-40:]
    return result


def main():
    key = ""
    try:
        raw = json.loads(sys.stdin.read(65536) or "{}")
        try:
            key = str(((raw or {}).get("endpoint") or {}).get("api_key") or "").strip()
        except AttributeError:
            key = ""
        ep = validate(raw)
        out = run(ep)
    except ValueError as e:
        out = {"ok": False, "checks": [{"name": "Settings on the card", "status": "fail", "detail": str(e)}]}
    except Exception as e:
        out = {"ok": False, "checks": [{"name": "Test", "status": "fail",
                                        "detail": f"The test itself failed: {type(e).__name__}: {e}"}]}
    print(json.dumps(make_stripper(key)(out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
