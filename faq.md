# jrSOCtriage — Frequently Asked Questions

Seeing something in the logs that looks wrong? Most "weird" behaviors are
expected. This page explains the common ones, scannable by symptom — search
the page for the term you saw in the logs.

---

### How do I stop jrSOCtriage from starting where I left off after extended downtime?

Delete the `.ingest_position` file. On the next start the pipeline begins at
end-of-file — new alerts only — and the downtime is intentionally skipped
rather than replayed. The position file defaults to `.ingest_position` and is
configurable via `paths.position_file` in your config.

---

### I just started it — how do I know it's working?

Watch the live log first:

```
sudo journalctl -u jrsoctriage -f
```

That shows you what the pipeline is actually doing in real time. From there:

1. **Look for errors** in the live output — anything failing to connect or
   parse will show up here.
2. **Confirm you have a live `alerts.json`** — that Wazuh is actively writing
   new alerts to the file the pipeline is reading. The pipeline starts at
   end-of-file and triages *new* alerts as they arrive, so if Wazuh isn't
   currently writing anything, there is nothing to triage yet and the pipeline
   will simply wait. A quiet pipeline with a live `alerts.json` and no errors is
   healthy — it is caught up and waiting for new alerts.

---

### How much does it cost to run?

It depends on your alert volume and escalation mode, and the dominant cost is
cloud LLM API calls (a local model is free per call — you only pay for the
hardware you already own). For a realistic level-6-plus-filters deployment on
the low-cost cloud model, costs run roughly a few hundred to a couple thousand
US dollars per year at typical SMB volumes, scaling with how many alerts survive
filtering to reach the LLM. Running a local model instead makes per-call cost
zero. See the cost section in the running instructions for the full breakdown,
the per-volume table, and the local-vs-cloud tradeoff.

---

### During 100% dedup, it looks like alerts aren't being processed. What's happening?

They have already been processed. The `[DEDUP]` line is retrospective: it
reports the ingest cycle that just *closed*, not one that is starting now. The
`[DEDUP_NOTE]` line states this inline. Nothing is being held or skipped — you
are reading a summary of work that is already done.

---

### Why does `[DEDUP]` show `rate_pct=100` for several cycles?

Because the incoming traffic for that period is highly correlated or repeating.
Common causes: a SPAN reconfiguration that reduced uncorrelated noise, proxy
blocks cutting scan noise, scheduled bursts, or normal business-hour patterns.
A high dedup rate is the pipeline working as designed — it is collapsing
repetitive alerts so the LLM only judges novel ones. Not a problem.

---

### Does a 4-minute dedup window mean the pipeline is 4 minutes behind real time?

No. The first alert in a dedup window is processed and shipped immediately. The
window governs how long repeats are collapsed together, not how long an alert
waits — the pipeline is never "a window" behind real time.

The repeats inside the window are not triaged or shipped; they are counted into
jrSOCtriage's frequency baseline, which later triages of the same rule and host
see. The window is timed from the first alert and repeats don't extend it, so a
source that keeps firing is triaged again once per window (per host and rule).

---

### Can dedup hide a different event behind the same rule?

Much less since 1.2.2. Some Wazuh rules cover many different events; every sudo
command is rule 5402, for example. For sudo, SSH logins, Windows logons and
Suricata alerts, dedup now also compares who, what or from where, so a second,
different command gets its own triage. At most 5 different ones per rule and host
do so in each window. Other rules still go by rule and host. See
`running_instructions.txt` → WHAT COUNTS AS A REPEAT.

---

### Why did I get two emails about the same thing?

One is for a single alert, the other for the group it was in. With alert
correlation on, the group gets its own verdict and its own email. The
group's subject has the word "Correlation" in it.

---

### Something happened on several machines. Why didn't correlation connect it?

Correlation looks at one host at a time in this version. Each host's alerts are
judged together, but nothing compares hosts with each other.

---

### I ran a suspicious script as a test. Why didn't jrSOCtriage say anything?

Check first whether your sensors did. jrSOCtriage judges what they report: if
nothing alerts, there is nothing to judge. Wazuh reports an SSH login, but by
default not the commands run in that session. Then check your notes. If a site
note says logins from your workstation are normal, a test from your workstation
is normal too.

---

### Why am I seeing ntopng errors — sometimes a red error saying ntopng didn't respond?

Two different situations produce the identical message:

```
ntopng request error: ('Connection aborted.',
RemoteDisconnected('Remote end closed connection without response'))
```

Both are benign. Tell them apart by what happens next.

**ntopng has no data for that host — the error *is* the answer.** Newer versions
of ntopng signal "no flow data for this host" by closing the connection instead
of returning an empty HTTP 200. This is typically an external IP that ntopng
never saw a local flow for. Nothing retries, because nothing failed: the alert
is fully triaged and simply proceeds without ntopng context for that one host,
which is correct — there is no context to add. The rate of these tracks how many
external or unknown hosts you are looking up, so it rises during load tests and
busy periods.

**A keep-alive connection closed underneath a worker — the retry succeeds.**
ntopng's embedded web server closes idle keep-alive connections aggressively.
Under concurrency a worker can reuse one at the moment ntopng closes it, which
surfaces as the same red error, and the automatic retry immediately succeeds.
You will see this for local hosts ntopng *does* have data for, and the log lines
for that same cycle report the data arriving (`ntopng returned data for 2/2
IP(s)`). It is most common right after a restart, when clearing a backlog puts
many workers on fresh connections at once — but any sustained high-concurrency
period produces it, restart or not.

Either way it is isolated to ntopng: Graylog and Zeek query the same host in the
same cycle and are unaffected, which is how you know it is not a network
problem. The retry behavior is correct and needs no configuration.

Worth investigating only if retries stop succeeding, or if ntopng stops
returning data for hosts it should have — that is ntopng being down, which is a
different symptom.

---

### What is `[LAG]` and why don't I see it in my logs?

`[LAG]` is diagnostic-only output logged at DEBUG level, hidden by default.
Enable the Debug toggle to see it while troubleshooting. It is suggestive, not
authoritative: for example, `stall_state=suspect` in a `[LAG]` line is the
passive lag logger labeling a queue that has aged past a threshold — usually a
normal burst draining. It is not a stall and it is not an active intervention.

---

### The pipeline says `abandoned=N` at shutdown — did I lose alerts?

No. `abandoned=0` is normal at a clean shutdown. `abandoned>0` only means the
graceful-drain budget elapsed while some workers were still mid-LLM-call
(shutdown during a heavy batch); those workers finish their HTTP calls during
teardown and still ship their results to Graylog, and the Final stats line
reflects those late completions.

If you *regularly* see `abandoned>0` at shutdown, it usually means the pipeline
is running further behind than the drain budget can clear in time — a sign the
LLM stage is the bottleneck. Consider adding more LLM endpoints so the queue
drains faster (see the endpoint and provisioning guidance in the running
instructions).

---

### Why is jrSOCtriage using more memory than usual?

Because it fell behind during a surge and held the backlog in memory rather
than drop alerts. That is deliberate.

**The backlog is unbounded, for fidelity.** jrSOCtriage reads alerts as fast
as they arrive, whether or not the workers can keep up. Anything the workers
can't take yet waits in memory, in order, until a worker is free. No alert is
skipped or thrown away to save memory, and the pipeline catches up as fast as
its workers allow once the surge passes.

**What that costs.** Each waiting alert takes memory — about 12–15 KB per
alert on our test system. A backlog of 40,000 alerts is roughly 0.5 GB; a
backlog of 200,000 is roughly 3 GB. Memory grows with the backlog for as long
as alerts arrive faster than the workers clear them.

**Why it doesn't go back down.** When the backlog clears, the memory is freed
inside jrSOCtriage, but the memory allocator keeps it rather than returning it
to the operating system. So the process stays at the size of its largest
backlog. That memory is reused: the next surge fills the space already held,
and the process only grows again if a backlog gets bigger than the largest one
before it. Restarting the service returns the memory. A restart is safe — the
read position is saved only once an alert is handed to a worker, so anything
still waiting is read again from the alerts file.

**Lookups are cached, so memory also moves without a backlog.** jrSOCtriage
caches aggressively. The results of anything it has to look up — IP
reputation, DNS, network and log context — are kept for reuse, so repeats for
the same host or address don't repeat the lookup. It also remembers recently
seen alerts so it can drop duplicates. How much these caches hold depends on
how many different hosts, addresses and alerts are active, so memory can rise
and fall with your traffic even when nothing is behind. The caches are pruned
on a schedule, and the allocator keeps their high-water mark the same way it
does for a backlog.

**If memory is higher than normal, two things happened:**

1. **There was a surge** — a burst of alerts far above your normal rate (a
   patch rollout or policy change touching many hosts, a scan, a noisy
   misconfiguration).
2. **Your LLM capacity wasn't enough to handle it** — the workers spend most
   of their time waiting on the LLM, so the surge outran how many triage calls
   they could make per minute.

**How to confirm it.** In Graylog, look at `jrsoc_process_time_s` for the
period. It is the time from when jrSOCtriage read an alert to when it shipped
it, so it rises while a backlog builds and falls back as it clears. A climb of
minutes, followed by a fall, is a backlog. If memory went up while
`jrsoc_process_time_s` stayed low, nothing was behind — that was the caches
filling.

**What to do about it.** Size for your surges, not your average — both
capacity and memory:
- **Enough LLM capacity** that surges don't build a backlog: more workers,
  burst mode (1.2), or — on a cloud endpoint that is the cap — a higher
  `max_concurrent`. See HOW TO SIZE WORKERS FOR YOUR DEPLOYMENT in
  `running_instructions.txt`. A faster LLM endpoint raises capacity too: the
  same workers make more calls per minute.
- **Enough memory for the backlog a surge can still build.** Leave headroom on
  the host above jrSOCtriage's normal size for the largest surge you expect:
  alerts behind × about 15 KB. A surge that puts 100,000 alerts behind needs
  roughly 1.5 GB more than normal; 200,000 needs roughly 3 GB. If the host runs
  out of memory first, the operating system can stop the service — the backlog
  is re-read on restart, but triage stops until then.

Higher memory after a surge, or a step up as the caches fill, is not a leak and
needs no action on its own. Memory that keeps climbing hour after hour while
`jrsoc_process_time_s` stays low is a different problem — report it.

---

### Why are alerts in Graylog (or my email) out of order?

Because jrSOCtriage can triage several alerts at once, and a later alert can
finish first — with more than one worker, on failover, or (since 1.2) when burst
mode sends an alert to a fast cloud model while an earlier one is still waiting
on a slower local model. For timelines, sort by the Graylog message `timestamp`,
which jrSOCtriage sets from the Wazuh alert time — not by when the verdict
arrived, `last_shipped_at`, `jrsoc_process_time_s`, or the order of emails.
`wazuh_first_seen` always holds the raw Wazuh time.

---

### I left an admin workstation locked and kept getting privileged-logon NOTEs on my domain controllers. Why?

A locked session is still a live session. Whatever runs in it keeps connecting
to the domain controllers, and for an administrator every one of those
connections is a privileged network logon, so each one produces a Windows 4672
("special privileges assigned") on the DC — even though nobody is at the
keyboard. A 4672 never says where the logon came from, so a site note that
covers the admin account only from certain workstations can't apply, and the
NOTE is the right answer on what the model can see.

The same happens with a domain-controller console session left signed in: it
keeps producing privileged logons with no source address, at odd hours.

What to do: sign out of admin sessions instead of locking them, on workstations
and on DC consoles. Better still, use a separate non-admin account for
day-to-day work on workstations — its network logons get no special privileges,
so there is no 4672.

---

### How do I find where a privileged logon with "no source" came from?

On Windows, a 4672 never carries a source, and a Kerberos network logon (4624,
type 3) on a domain controller can show no source address and no workstation.
Trace it in two steps, on the computer that logged the event:

1. **Find the 4624 with the same logon ID.** It gives the logon type, the
   account, the source address (if any), the logon process, and the Logon GUID.
   In PowerShell the 4624 fields are `Properties[7]` (logon ID), `[8]` (logon
   type), `[5]` (account), `[18]` (source address), `[9]` (logon process), `[10]`
   (authentication package), `[11]` (workstation), `[12]` (Logon GUID).
2. **For a Kerberos logon, find the service ticket (4769) with the same Logon
   GUID** on the domain controller that issued it (4769 `Properties[9]`). It
   shows the account (`[0]`), the service (`[2]`) and the client address (`[6]`).
   **Search back up to 10 hours:** Kerberos tickets are cached, so there may be
   no ticket event anywhere near the logon time — that is not a sign that
   auditing is off.

A client address of `::1`, `127.0.0.1` or `-` on a domain controller means the
DC itself — typically a console session that is still signed in.

---

### Why is `process_time_s` sometimes very high?

It is end-to-end pipeline latency for that alert, and it is usually one of two
things: backpressure (the worker pool is full) or LLM slowness. Check `[BATCH]`
`backpressure_waits` and your LLM response times to see which. It is a latency
figure, not an error.

---

### Why does the pipeline keep running for minutes after I asked systemd to stop it?

Worker threads finish their in-flight HTTP calls until those calls return,
rather than being killed mid-request. This is bounded by systemd's
`TimeoutStopSec=300` and a graceful drain budget of 60 seconds. Any completions
during that drain still ship to Graylog, so nothing in flight is lost.
