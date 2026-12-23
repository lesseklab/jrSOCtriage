#!/usr/bin/env python3
"""
jrSOCtriage - Run summary (v1.2.2)
How the pipeline has been doing: verdicts, response times, tokens and failures,
worked out from the service's own log. Read-only: it changes nothing.

  sudo python3 run_summary.py                                   since the last start
  sudo python3 run_summary.py "2026-12-21 21:00"                from then until now
  sudo python3 run_summary.py "2026-12-21 21:00" "2026-12-22 07:00"

Times are local. It reads the system journal, so it can only go back as far as the
journal does, and says so when that is less than you asked for.

It depends on the wording of these log lines: "responded in", "Shipped to Graylog",
"Triage:", "Correlated:", "stopped by a correlation rule" and "Failed (". Change one
of those and change it here too; test_run_summary.py checks them.
"""
import argparse
import math
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime

UNIT = "jrsoctriage"
VERDICTS = ("SUPPRESS", "NOTE", "NOTIFY", "FAILED")
_V = "|".join(VERDICTS)
REPLY = re.compile(r"\[([^\]]+)\] \S+ responded in ([\d.]+)s(?:.*?route=(\w+))?(?:.*?out_tokens=(\d+))?")
SHIPPED = re.compile(r"Shipped to Graylog: (\S+) gelf_gap_s=[\d.]+ process_time_s=([\d.]+)")
TRIAGE = re.compile(rf"Triage: (\S+) \| \[\d+\] ({_V}) /")
CORRELATED = re.compile(rf"Correlated: (\S+) (\d+) alerts \| (\S+) \| ({_V}) / \S+ \| id=\S+ took=([\d.]+)s")
STOPPED = "stopped by a correlation rule"
FAILED = re.compile(r"\[([^\]]+)\] Failed \((.*)\) . trying next")


class Summary:
    """Everything counted from the log, one line at a time."""

    def __init__(self):
        self.replies = {"Triage": defaultdict(list), "Correlation": defaultdict(list)}   # endpoint -> [(s, tokens)]
        self.ship = {}
        self.verdicts = defaultdict(list)       # verdict -> [seconds from pick-up to verdict]
        self.labels = defaultdict(Counter)      # relationship -> verdicts
        self.took, self.sizes, self.hosts = [], Counter(), Counter()
        self.stopped, self.failures, self.lines = 0, Counter(), 0

    def add(self, line):
        self.lines += 1
        m = REPLY.search(line)
        if m:
            use = "Correlation" if m[3] == "correlation" else "Triage"
            self.replies[use][m[1] + (" (burst)" if m[3] == "burst" else "")].append(
                (float(m[2]), int(m[4]) if m[4] else None))
            return
        m = SHIPPED.search(line)
        if m:
            self.ship[m[1]] = float(m[2])
            return
        m = TRIAGE.search(line)
        if m:
            self.verdicts[m[2]].append(self.ship.get(m[1]))
            return
        m = CORRELATED.search(line)
        if m:
            self.hosts[m[1]] += 1
            self.sizes[int(m[2])] += 1
            self.labels["(no label)" if m[3] == "-" else m[3].replace("_", " ")][m[4]] += 1
            self.took.append(float(m[5]))
            return
        if STOPPED in line:
            self.stopped += 1
            return
        m = FAILED.search(line)
        if m:
            self.failures[(m[1], m[2][:70])] += 1


def times_table(rows):
    def pct(s, p):
        return s[min(len(s) - 1, math.ceil(p / 100 * len(s)) - 1)]
    print(f"{'Seconds':<34}{'count':>7}{'average':>10}{'median':>9}{'95%':>9}{'99%':>9}{'longest':>10}")
    for label, a in rows:
        s = sorted(x for x in a if x is not None)
        if not s:
            print(f"{label:<34}{0:>7}")
            continue
        print(f"{label:<34}{len(s):>7}{sum(s) / len(s):>10.1f}{pct(s, 50):>9.1f}{pct(s, 95):>9.1f}"
              f"{pct(s, 99):>9.1f}{s[-1]:>10.1f}")


def report(d, start, end):
    secs = max(1.0, (end - start).total_seconds())
    hours, rest = divmod(int(secs), 3600)
    print(f"jrSOCtriage summary: {start:%Y-%m-%d %H:%M:%S} to {end:%Y-%m-%d %H:%M:%S}  ({hours} h {rest // 60} min)")
    per_day = 86400 / secs

    def reply_rows(use):
        by = sorted(d.replies[use].items(), key=lambda x: -len(x[1]))
        return [("LLM reply", [s for _, a in by for s, _ in a])] + (
            [(f"  {k}", [s for s, _ in a]) for k, a in by])

    n = sum(map(len, d.verdicts.values()))
    print(f"\nTRIAGE: {n:,} alerts  ({n * per_day:,.0f} a day at this rate)\n")
    times_table(reply_rows("Triage") + [("Picked up to verdict", [s for a in d.verdicts.values() for s in a])])
    print(f"\n{'Verdict':<34}{'count':>7}{'share':>10}")
    for v in VERDICTS:
        k = len(d.verdicts[v])
        if k or v != "FAILED":
            print(f"{v:<34}{k:>7}{100 * k / max(1, n):>9.1f}%")

    c = len(d.took)
    if c or d.stopped or d.replies["Correlation"]:
        print(f"\nCORRELATION: {c:,} groups  ({c * per_day:,.0f} a day at this rate)"
              + (f", {d.stopped:,} more skipped by a correlation rule" if d.stopped else "") + "\n")
        times_table(reply_rows("Correlation") + [("Group closed to result", d.took)])
        shown = [v for v in VERDICTS if v != "FAILED" or any(x[v] for x in d.labels.values())]
        print(f"\n{'Relationship':<34}{'count':>7}{'share':>10}" + "".join(f"{v:>10}" for v in shown))
        for k, x in sorted(d.labels.items(), key=lambda i: -sum(i[1].values())):
            t = sum(x.values())
            print(f"{k:<34}{t:>7}{100 * t / c:>9.1f}%" + "".join(f"{x[v]:>10}" for v in shown))
        if c:
            print("\nAlerts in a group: " + ", ".join(f"{k} alerts x{v}" for k, v in sorted(d.sizes.items())))
            print("Hosts: " + ", ".join(f"{k} {v}" for k, v in d.hosts.most_common(8)))

    print(f"\n{'LLM ENDPOINTS':<34}{'replies':>7}{'busy':>10}{'output tokens':>16}{'per reply':>11}")
    total = [0, 0.0, 0]
    unknown = False
    for use in ("Triage", "Correlation"):
        for k, a in sorted(d.replies[use].items(), key=lambda x: -len(x[1])):
            busy, tokens = sum(s for s, _ in a), [t for _, t in a if t is not None]
            unknown |= len(tokens) < len(a)
            total = [total[0] + len(a), total[1] + busy, total[2] + sum(tokens)]
            print(f"{k + (' (correlation)' if use == 'Correlation' else ''):<34}{len(a):>7}{100 * busy / secs:>9.1f}%"
                  + (f"{sum(tokens):>16,}{sum(tokens) / len(tokens):>11,.0f}" if tokens else f"{'not logged':>16}"))
    print(f"{'Total':<34}{total[0]:>7}{100 * total[1] / secs:>9.1f}%"
          + (f"{total[2]:>16,}" if total[2] else f"{'not logged':>16}"))
    print("Busy is reply time as a share of the period; calls running side by side can take it over 100%.\n"
          "Output tokens include any reasoning. Prompt (input) tokens are not in the log."
          + ("\nSome replies had no token count, so the real total is higher." if unknown and total[2] else ""))

    if d.failures:
        print("\nFAILED LLM CALLS (the next endpoint was tried)")
        for (ep, why), k in d.failures.most_common():
            print(f"{k:>7}  {ep}: {why}")


def run(args):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def last_start(unit):
    try:
        out = run(["systemctl", "show", unit, "-p", "ActiveEnterTimestamp", "--value", "--timestamp=unix"])
        seconds = float(out.lstrip("@"))
        return datetime.fromtimestamp(seconds) if seconds > 0 else None
    except ValueError:
        return None


def oldest_entry(unit):
    """When the journal's first line for this service was written, or None."""
    try:
        p = subprocess.Popen(["journalctl", "-u", unit, "-o", "short-unix", "--no-pager", "-q"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        first = p.stdout.readline()
        p.kill()
        p.wait()
        return datetime.fromtimestamp(float(first.split()[0]))
    except (OSError, ValueError, IndexError):
        return None


def when(text):
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text.strip(), fmt)
        except ValueError:
            pass
    raise argparse.ArgumentTypeError(f'"{text}" is not a time. Use "YYYY-MM-DD HH:MM", with the quotes.')


def main():
    p = argparse.ArgumentParser(description="Summarize a jrSOCtriage run from the service's log. Changes nothing.")
    p.add_argument("start", nargs="?", type=when, help='local time, "YYYY-MM-DD HH:MM" (default: the last start)')
    p.add_argument("end", nargs="?", type=when, help="local time (default: now)")
    p.add_argument("--unit", default=UNIT, help=f"the service's name (default {UNIT})")
    o = p.parse_args()
    end = o.end or datetime.now().replace(microsecond=0)
    start = o.start or last_start(o.unit)
    if start is None:
        sys.exit(f'{o.unit} isn\'t running, so there is no last start. Give a start time: '
                 f'sudo python3 run_summary.py "YYYY-MM-DD HH:MM"')
    start = start.replace(microsecond=0)
    if start >= end:
        sys.exit("The start time has to be before the end time.")

    d = Summary()
    try:
        # @seconds is exact whatever the clock does; the end second is included.
        j = subprocess.Popen(["journalctl", "-u", o.unit, "-o", "cat", "--no-pager", "-q", "--since",
                              f"@{int(start.timestamp())}", "--until", f"@{int(end.timestamp()) + 1}"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    except OSError:
        sys.exit("journalctl was not found. This needs a system that runs jrSOCtriage under systemd.")
    for line in j.stdout:
        d.add(line)
    j.wait()
    if not d.lines:
        sys.exit("No log entries for that period. If there should be some, run this with sudo.")
    first = oldest_entry(o.unit)
    if first and (first - start).total_seconds() > 60:
        print(f"NOTE: the log only goes back to {first:%Y-%m-%d %H:%M:%S}, so everything before that is missing.\n"
              f"The counts and rates below are for the time the log covers.\n")
        start = first.replace(microsecond=0)
    report(d, start, end)


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        pass
