# jrSOCtriage

jrSOCtriage is a SOC context aggregation pipeline. It collects evidence from across Wazuh, Graylog, Zeek, ntopng, and threat intelligence sources for every alert, builds a unified record of everything a human analyst would have gathered manually, and uses an LLM to triage and direct investigation — preserving visibility into low-severity signals that traditional suppression-based approaches lose.

**License:** Custom source-available — free for personal, educational, research, and internal organizational use (including for-profit companies protecting their own systems). For hosting-as-a-service, MSSP/MDR use, embedding in commercial products, public forking, or distribution of modified versions, a separate commercial license is required. See the `LICENSE` file for terms.

---

## What it does

A typical SOC analyst handling a single Wazuh alert pivots between six or seven tools — Wazuh, Graylog, Zeek, ntopng, AbuseIPDB, Whois, reverse DNS — and spends five to ten minutes building context before they can even decide whether the alert matters. jrSOCtriage collapses that work into a single record per alert.

Every alert gets enriched with:

- The alert itself (Wazuh rule data + raw event)
- System logs from Graylog (windowed around the alert time)
- Zeek network flows (connections, DNS, NTLM)
- ntopng active flow data (including L7 protocol labels)
- AbuseIPDB scores, reverse DNS, and Whois enrichment for external IPs
- Frequency baseline (last hour / last 24h / last 7d) — was this alert a spike or routine?
- Host inventory context, network notes, sensor caveats, and per-rule guidance

That aggregated record is then handed to an LLM, which produces:

- A verdict: `NOTIFY`, `NOTE`, or `SUPPRESS`
- A confidence level
- A one-sentence summary
- Reasoning citing specific evidence
- Suggested investigation commands when applicable

`NOTIFY` and `NOTE` outcomes can be emailed. With alert correlation on (1.2.2, off by default), alerts that arrive close together on one host are also judged as a group. All outcomes are shipped to Graylog, where they are searchable and dashboardable.

The result: where a human analyst would spend five to ten minutes per alert, jrSOCtriage produces an analyst-ready record in seconds. In this project's home lab, that compresses ~29,000 raw Wazuh alerts per day (with observed bursts up to ~43,000 on storm days) down to ~0-2 NOTIFY and ~10-80 NOTE notifications a day (NOTIFY at the steady state reached after sustained tuning; the NOTE range depending on configuration — tighter rules and host notes drive it down, escalate-everything mode drives it up). See *Design philosophy* below for the full funnel and what "tuned" means.

And it scales far past a home lab. jrSOCtriage was designed for a target of roughly 900,000 alerts per day — and blew past it by more than 35×. In the 1.2 load tests (December 2026), the full pipeline — enrichment, dedup, rules, LLM triage, and Graylog shipping — processed everything it was handed cleanly at **~34 million alerts per day**, an hour per run: every alert read was processed, nothing failed in the pipeline, and nothing was pending at the end. The heaviest run made **12,000 LLM calls in the hour** (peak 997 a minute), on a single modest server — a 4-vCPU VM on the standard Python build — with a cloud LLM endpoint handling the triage calls. Crucially, that load was not fabricated: the test multiplies *real alerts from this project's live environment* across synthetic host identities, preserving real rule IDs, field structure, and enrichment-triggering content — so the rate each hour reflects real, organic alert volume scaled up, and every stage did its genuine work at that volume, not a microbenchmark on throwaway JSON. That ~34M/day is on the order of **1,000× this project's real production volume** — and it is what the multiplied load produced, not a ceiling the pipeline reached. (The 1.1 tests ran clean to ~29.8M/day across about three hours.) The test was also deliberately harder than a real enterprise on three independent axes: the source network was minimally hardened (configuration problems left generating alerts), atypically noisy with chaotic unmanaged consumer-IoT traffic (harder to triage than managed corporate endpoints), and run with **zero Wazuh-side filtering of any kind** — the full unfiltered firehose reached the pipeline, where a real deployment trims most of its volume at the manager before triage ever sees it. Worst-case cloud cost in the 1.1 tests (~29.8M/day, ~11,100 LLM calls in the hour) was about **$8/hour** (on the low-cost cloud model of the time, and even that includes a large share of repetitive self-monitoring traffic a normal deployment won't generate). A real install runs an easier environment at a fraction of the volume — so the practical ceiling sits far above anything a real deployment will reach. See *Scale and limits* for the full numbers, the per-source detail, and the honest caveats.

**1.2 load test:** about **34.6 million alerts a day**, with 12,000 LLM triage calls an hour at ~8 s each, on the standard Python build — no lag and no lost alerts (1,468,542 alerts read and completed in the hour, 0 pending at the end). That run kept 260 workers resident and used about one CPU core; with burst mode carrying the peaks, the same load ran on a third to a half of a core. (CPU figures were measured inside a VM, where one host core fully busy reads as roughly 150–170%; see the caveat in `running_instructions.txt` → STORM TEST HISTORY.) Details in `running_instructions.txt` → STORM TEST HISTORY.

**With alert correlation (1.2.2):** an hour at 200× our lab's alert volume, about 2,000 hosts with an agent plus 2,400 devices seen only on the network. 334,581 alerts (a rate of 8 million a day), 3,200 triage calls and 1,721 correlations, all on a cloud LLM. Every alert was accounted for, on 10% of one CPU core and under 0.5 GB of memory.

---

## How it works

```
Wazuh alerts.json
       │
       ▼
   ingest ──► dedup ──► enrich + baseline
                              │
                              ▼
                      Graylog logs +
                      Zeek flows +
                      ntopng flows +
                      AbuseIPDB / RDNS / Whois
                              │
                              ▼
                        rules engine
                              │
                              ├─► escalate to LLM?
                              │
                ┌─────────────┴─────────────┐
                │                           │
                ▼                           ▼
        anonymize (cloud only)     ship to Graylog
                │                  (no LLM verdict)
                ▼
            LLM endpoint
       (Ollama / Anthropic /
        OpenAI / Gemini / llama.cpp)
                │
                ▼
        de-anonymize response
                │
                ▼
        ship to Graylog
        (with LLM verdict)
                │
                ▼
        email if NOTIFY/NOTE
```

The LLM runs in **goldfish mode**: each alert is one prompt, with no memory between alerts. The LLM does not learn the network — instead, the network is described to it on every call via Sensor Context, Network Notes, Host Notes, and Rule Notes. This makes the system deterministic in the prompt-quality sense: the same alert with the same context produces the same verdict, regardless of what happened earlier in the day.

This is a deliberate design choice. Stateful LLM agents introduce nondeterminism that is hard to debug. Goldfish mode keeps the system auditable: every verdict is fully traceable back to the prompt that produced it.

That said, the NOTIFY-versus-NOTE line is a judgment call on genuinely borderline alerts, and the same alert can reasonably land either way — the operator shapes where that line falls by telling the LLM what matters in their specific environment through Host Notes and Rule Notes.

---

## Running across many domains or clients

The deployment model for a corporation or an MSSP is simple — **one shared Graylog, multiple jrSOCtriage installs, one per security domain or client org.** The installs are lightweight; several can run on the same VM. Each install is tagged with its own `jrsoc_org` and `jrsoc_security_domain`, and because that tag travels with every NOTIFY, the shared Graylog becomes a single console where every escalation is cleanly attributed to the right org and domain. That org/domain tag is the tenant identifier, built in from the start: jrSOCtriage is designed for multiple tenants as one install per tenant (one install, one security domain or org, a team of co-equal administrators sharing it). The tenant tag does the separation, the shared Graylog does the aggregation.

This tells two stories with the same mechanism. For a **corporation**, one company runs multiple internal security domains (workstations, servers, DMZ, cloud, a subsidiary, the lab) — each its own install with its own enrichment context, all feeding one shared Graylog, so the security team sees every domain's escalations in one place, each tagged to its domain. For an **MSSP**, one provider serves many client organizations, where `org` is the client identifier (Client A, Client B, Client C) with security domains subdividing within each client. The MSSP's analysts never log into each client's environment; NOTIFYs from every client's install land in the MSSP's one shared Graylog, tagged by client and domain, as a single aggregated console across the entire client base.

Four capabilities carry the operational load so running many installs scales without per-install drudgery. **Import hosts from Wazuh** populates an install's whole inventory straight from its Wazuh agents in one step, verified against DNS and re-runnable, instead of hand-typing hundreds or thousands of hosts. **Renumber / re-verify** keeps an inventory correct as an environment changes without rebuilding it by hand. **Roles** let you write context once and apply it to many: define a role like `sales_laptop` or `domain_controller` once and every host tagged with it carries that context into triage, maintained in one place instead of copied into hundreds of host notes — and for an MSSP this compounds, since a role written once is reused across the entire client base, so onboarding the next client is cheap because the role library already exists. **Merge inventory across domains** brings one domain's host context into another so a host seen in more than one place (a roaming laptop, a shared server, a failover-routed agent) carries its context wherever it is triaged. (Setting these up — Wazuh API credentials, endpoints, and the step-by-step — is covered in `running_instructions.txt`; this section is about the shape of the deployment, that file is about wiring it up.)

**Where this goes next — local then shared multi-tenancy:** the tenant identifier is already present today, and the roadmap extends it in two steps. First comes **local multi-tenancy**: a tenant-aware interface on the existing storage — a tenant selector in the GUI, role-based access control (admin / analyst / auditor), per-tenant LLM endpoint configuration, and a per-tenant audit log — so several orgs or domains are managed from one interface on one install, no new database backend required. Then comes **shared multi-tenancy** at v2.0: a PostgreSQL backend with multi-host scale and per-tenant resource isolation, where the tenant model spans infrastructure rather than living on a single install. Both steps build on the identifier that already exists rather than bolting on a new model. Multi-domain operation works now; local multi-tenancy makes managing it from one interface easier; shared multi-tenancy scales it across hosts. See `roadmap.md` for the current version sequence.

---

## Design philosophy

**Explain noise, don't suppress it.** A suppressed Wazuh rule never fires — you lose all visibility into that rule's events forever. An *explained* rule still fires, gets evaluated by the LLM with the explanation as context, and gets a `SUPPRESS` verdict if conditions match. If something abnormal happens that doesn't match the explanation, the LLM still surfaces it. This costs more LLM tokens than hard suppression but keeps the system honest.

A hybrid is supported: hard-suppress in Wazuh what is genuinely irrelevant noise (legitimate static rules), and explain in jrSOCtriage what is contextual noise (rules that are noisy in some situations and meaningful in others).

**Context aggregation > per-tool pivoting.** The product isn't the LLM. The product is a record that contains everything a human analyst would have gathered manually, plus an LLM verdict. Even if the LLM is wrong, the record is still more useful than a raw Wazuh alert.

This approach is what makes the triage layer actually triage rather than just relay. In this project's home lab, ~29,000-30,000 raw Wazuh alerts per day are reduced to ~2,400 after deduplication (dedup — collapsing repeat fires of the same rule on the same host within a short window into a single record; it runs before any LLM sees an alert) — a ~12:1 collapse ratio. The first alert for a rule on a host is triaged at once and opens the window; repeats inside the window are counted, not triaged, and the window is timed from the first alert. The counts go to jrSOCtriage's frequency baseline, so later triages of the same rule and host see how often it has been firing. Note that this is deduplication, not a frequency threshold: dedup fires the first occurrence of a signature immediately and holds back only the repeats, so a new condition is not held back while a count builds up. What counts as a repeat is the rule and the host; for sudo, SSH logins, Windows logons and Suricata, dedup also compares who, what or from where (1.2.2), so a different event isn't taken for a repeat. Compared with a Wazuh timeout suppression (fire once, then ignore the rule for a while), it works about the same. The dominant tuning variables here are `dedup_silence_seconds` (longer windows collapse high-frequency repeat-fire patterns more aggressively; this project runs 240s) and `always_include` networks — an optional, manually-configured list of CIDRs where every alert that gets past dedup goes to the LLM regardless of rule level (typically used for high-value hosts like DMZ web servers, domain controllers, or VPN gateways). always_include is empty by default; operators add networks deliberately. In this project's lab the DMZ web server's CIDR is in always_include, so reducing that host's exposure to external scanners (firewall hardening, blocking aggressive scanner IPs upstream) directly reduces LLM volume. From there, two operating modes have been validated:

- **Escalate everything to the LLM** (min_rule_level lowered, no rule-level filtering): all ~2,400/day are sent to the LLM. This has been this project's mode for all but a week of the development period, and is the mode used for the sustained-load characterization documented under *Scale and limits*. It is practical here because the lab's LLM is local (no per-call cost); a deployment paying per cloud call, or conserving a shared GPU, will normally prefer the filtered mode below.
- **Level 6 + rule filters** (default min_rule_level, `rules.json` populated with site-specific suppressions for chatty rules): ~240/day reach the LLM. min_rule_level=6 is the biggest cut, with rules.json's pre-LLM mechanisms (`never_escalate`, severity downgrades, conditional filters, rate limits) suppressing chatty rules before they consume an LLM call. rules.json also has post-LLM functions (rule notes and per-host rule notes that inform the verdict) which don't affect LLM call volume. `hosts.json` operates entirely downstream of the LLM — it informs the verdict (known-benign host context makes SUPPRESS more likely) and suppresses NOTIFY emails for hosts in always-suppress lists, but does NOT reduce LLM call volume. Pre-LLM filtering saves cost and capacity; post-LLM context (hosts.json notes plus rules.json rule notes) improves verdict quality and saves operator attention.

In either mode, the operator typically sees **~0-2 NOTIFY emails per day** at the home-lab volumes documented here, after sustained tuning — that's the high-priority bucket where an analyst is being asked to act. NOTE volume is separate and depends on the operating mode: escalate-everything produces ~50-80 NOTE/day (broader visibility into low-severity signals — CVEs on internal hosts, unusual but explainable traffic, etc.); level-6-plus-filters produces ~10-15 NOTE/day. NOTIFY is comparable across modes because the LLM applies the same severity logic whether it's seeing 240 or 2,400 alerts.

A fresh deployment's day-one numbers depend on what Wazuh-side filtering you already have in place upstream. An operator with a heavily-tuned Wazuh deployment may land at or below 240 alerts/day to the LLM on day one; an operator with default Wazuh rules and no custom suppression may land much higher. The 240/day figure is what this project's home-lab Wazuh configuration produces after dedup, level-6 filtering, and the populated `rules.json` (pre-LLM rule suppression) — your starting point will depend on how much filtering your upstream Wazuh is already doing. `hosts.json` does not reduce LLM call volume; it affects the verdict the LLM produces and the NOTIFY-email behavior after triage.

For reference, this project's home-lab environment produced **~5-10 NOTIFY/day before any `rules.json`, `hosts.json`, or site-specific note context tuning had been done** — using only Wazuh's default filtering, dedup, and level-6 baseline. That's the realistic operator load for the first week or two of a new deployment in an environment broadly similar to this one. NOTIFY volume then drops as tuning accumulates: after a couple weeks of tuning it settled to ~2-3/day, and after a month or more of continued tuning (note contexts accumulating, plus refinement of host and rule context through the kind of LLM-conversation-driven note-writing described in writing_notes.md) it reached the current ~0-2/day steady state. The tuning is a continuing curve, not a one-time step — each note that explains a recurring benign pattern moves one more class of alert off the NOTIFY pile.

The pipeline is designed to operate as a feedback loop, and the loop runs on operator attention: when a NOTIFY or NOTE arrives that you can immediately explain in your environment ("oh, that's just the nightly backup", "that's the WSUS server checking in", "that's the kid's gaming PC shutting down"), the explanation you would have given to a human analyst is exactly what the LLM needed to make a better verdict. Write that explanation into a note, and the next time the same pattern fires the LLM has the context to either downgrade NOTIFY → NOTE or NOTE → SUPPRESS without operator involvement. Each NOTIFY-or-NOTE you successfully explain converts into reduced future workload.

The flip side: alerts that fire repeatedly with the same SUPPRESS verdict are already silent — they're not costing attention. Wrongly-suppressed alerts are real in principle (a SUPPRESS verdict that should have been NOTIFY or NOTE is a missed signal), but detecting them is hard: by definition, they're not in front of you, and finding one requires knowing in advance which alerts should have escalated. In this lab's continuous local-model production operation (gemma4:26b from April 2026, Qwen4-35B-A3B since December 2026), no observable wrong-SUPPRESS has been identified — that's absence of evidence, not evidence of absence, but it's reason not to prioritize SUPPRESS-sampling as routine work. Tune what reaches you, not what doesn't.

Three intervention layers, ordered by effect on LLM volume:

1. **`rules.json` pre-LLM suppression** (`never_escalate`, severity downgrades, `escalate_if` filters) — suppresses or downgrades the rule before it reaches the LLM. Reduces LLM call volume and cost. Use when the rule is genuinely uninformative everywhere — almost no real deployment has many of these.
2. **`rules.json` rule notes** (`note` and per-host `host_notes` for the rule) — leaves LLM call volume unchanged but informs the LLM about why the rule fires and what evidence to weigh. Improves verdict quality and downgrades over-escalations. This is the most common feedback-loop action.
3. **`hosts.json` host notes** — leaves LLM call volume unchanged but provides host-specific context the LLM uses when reasoning about alerts on that host. Improves verdict quality across all alerts on the host.

Which layer to use depends on intent: pre-LLM suppression when you're confident the rule is noise everywhere (rare); rule notes when the rule is genuinely informative but needs site-specific context (the common case); host notes when the same rule means different things on different hosts (also common).

**A subtlety worth knowing:** there is less friction in writing a `hosts.json` note (one place, one host, done) than in writing a per-host rule note inside `rules.json` (find the rule entry, add the host key, write the note). Operators naturally reach for the easier tool — but the per-host rule note is frequently the right tool because it's surgical. A `hosts.json` note expands the prompt for **every alert on that host**, regardless of rule. A per-host rule note inside `rules.json` only expands the prompt when **that specific rule fires on that specific host**. For a busy host that generates many different alerts daily, this is the difference between paying the note's token cost on every alert versus paying it only on the alerts where it actually matters. When a recurring over-escalation pattern is rule-specific (rule X fires repeatedly on host Y because of a known cause), put the explanation in `rules.json` host_notes, not `hosts.json`. Reserve `hosts.json` for host-wide context that applies regardless of which rule fired.

See `writing_notes.md` for guidance on building the note contexts (covers both host notes and rule notes).

**Implication for SMB scaling:** an environment 10× the size of this project's test lab (roughly 290,000-300,000 raw Wazuh alerts per day) would, with **normal Wazuh-side filtering active** (min_rule_level, agent groups, rule exclusions — the configuration almost every real deployment runs), land at approximately 2,400 alerts/day reaching the LLM at the *steady-state mean*. That's the same daily total this project's single RTX 3090 has handled comfortably in continuous operation.

However, **mean throughput is not the binding constraint at SMB scale; surge behavior is.** Home-lab steady-state numbers: raw alert rate averages ~21/min (30,000/day ÷ 1,440 min); LLM call rate averages ~1.6/min (2,400/day ÷ 1,440 min). A single 3090 worker at parallel 1 has a theoretical peak that depends on the model and inference engine: ~4 LLM calls/min for gemma4:26b on Ollama (~15s mean response), ~5.3/min for gemma4:26b on llama.cpp (~11.4s mean), and ~7.5/min for the current Qwen4-35B-A3B on llama.cpp (~8s mean). Against the ~1.6/min steady-state load that is roughly 2×+ operational headroom on gemma4/Ollama, ~3× on gemma4/llama.cpp, and ~4-5× on Qwen4 — the faster setup simply leaves more margin. After reserving ~40% capacity to absorb p95-vs-mean variance and surge, both still sit comfortably above steady-state.

At 10× raw scale (SMB ~300k raw/day) with normal Wazuh-side filtering: raw rate becomes ~210/min, but **LLM call rate stays at the same ~1.6/min as home-lab escalate-everything** because the filtering layer scales proportionally — this home lab's filtered mode produces 240 LLM calls/day from 30k raw (a 1:125 raw-to-LLM ratio); the same filtering aggressiveness applied to 300k raw produces 2,400 LLM calls/day (same 1:125 ratio). The math: 10× raw × normal filtering = same LLM-call volume as this home lab generates in escalate-everything mode, which is exactly what the single 3090 has been handling continuously. The filtered-SMB case therefore has the same operational headroom on a single 3090 as this home lab does — ~2×+ on gemma4/Ollama, ~3× on gemma4/llama.cpp, ~4-5× on Qwen4/llama.cpp, against ~1.6 calls/min actual. **Steady-state sizing is not the SMB problem in filtered mode.**

Surge behavior is the SMB problem. Storms — Wazuh agent restarts, scheduled scans, correlated network events — push peak LLM call rate higher temporarily, and at 10× raw scale the surge envelope is also ~10× larger. How much higher peak LLM-call rate climbs during surge depends on whether the surge alerts are mostly repeat-fire patterns (dedup collapses them efficiently, modest LLM-call bump) or genuinely diverse alerts (dedup doesn't help much, larger LLM-call bump). This project has run through many real surges in production: over 20 storm events of 5,000+ alerts, numerous days at double the normal volume, and a day at about 3× normal (December 2026). Most storms are repeat fires that deduplication absorbs — one 10,866-alert burst from a single misconfigured agent became one LLM call and one notification. See STORM TEST HISTORY in `running_instructions.txt`. Beyond that, the 1000x load tests (see *Scale and limits*) replayed this lab's real alert stream at about 34 million alerts a day.

Realistic SMB sizing therefore depends on operating mode and surge characteristics:
- **Filtered SMB, low surge** (typical office, no unusual alert-generating events): single 3090 is likely sufficient with the same ~2× headroom this home lab demonstrates. Cloud fallback recommended for tail absorption but not strictly required.
- **Filtered SMB, high surge** (large environments with frequent scheduled scans, agent fleet churn, or active networks): cloud fallback as primary is the operationally simplest path. Adding a second local worker provides additional buffer.
- **Escalate-everything mode at SMB scale** (deliberately atypical, like this home lab): LLM call rate scales linearly with raw volume — at 10× that's ~16 calls/min steady-state, exceeding a single 3090's operational capacity (~3 calls/min on gemma4, ~4-5 on Qwen4) by roughly 3-5×. Multi-worker or cloud-primary required.
- **dedup_silence_seconds tuning** — widening the window shifts surge into dedup collapse, reducing peak LLM call rate; SMBs facing surge-bound sizing should tune dedup_silence_seconds before adding hardware.
- **max_batch_size scaling** — at SMB raw alert volumes, the default `max_batch_size=250` becomes a real constraint that fails *silently* if undersized. The pipeline must absorb burst arrival patterns, not just steady-state rate. This lab measured an 8% drop rate at `max_batch_size=100` (10× steady-state floor) and 0% drops at the current default of 250 (25× steady-state floor) — establishing 25× steady-state as the measured operational floor for bursty real-world traffic. At 10× home-lab raw volume, the 25× target is ~2,600 alerts per cycle; the default of 250 would be only ~2.4× SMB steady-state (worse than the home-lab case that already lost 8%), so SMB drop rate at the default would be substantially higher than 8% — likely 30-50%+. At 30× raw volume the 25× target is ~7,500. Raise `max_batch_size` aggressively for SMB deployments or shorten `poll_interval_seconds` to compensate — see `running_instructions.txt` → MAX_BATCH_SIZE section for the formula, the measured 8% drop evidence, worked examples, and diagnostic check.

**Surge handling.** Burst mode (1.2) handles surges automatically: when alerts back up behind the LLM, it adds workers on top of Max Workers and sends their calls to your fallback or cloud endpoints, then retires them about 10 seconds after the queue clears. It is off by default; see `running_instructions.txt` → QUALITY OF SERVICE. Burst mode needs somewhere to send the extra calls — a fallback or cloud endpoint. A local-only deployment with one GPU has no spare capacity for it, so the options there are: (a) add a cloud fallback and turn burst mode on — the local card handles normal load and the cloud takes only the overflow during a surge; (b) add a second local card; or (c) size the card so its average duty stays around 25–50%, leaving headroom for a surge to drain into. Either way, run a few workers (2–4) rather than one: while one waits on the LLM, the others finish deduplication, enrichment and shipping. And most storms are repeat fires of the same rule on the same host, which deduplication absorbs before they reach the LLM (see the worker-sizing discussion below for the math).

`dedup_silence_seconds` is the single most powerful tuning variable for LLM volume control after Wazuh-side filtering. This project's dedup window was originally 30s producing ~4,000 LLM calls/day in escalate-everything mode; widening to 240s collapsed high-frequency repeat-fire patterns more aggressively and reduced LLM volume to ~2,400/day with no loss of operationally-meaningful coverage. SMB operators tuning their own deployment should treat dedup_silence_seconds as a primary cost-control AND surge-control knob.

The relationships across deployment scale and operating mode summarized:

| Deployment                         | Raw alerts/day | LLM calls/day | NOTIFY/day |
|------------------------------------|----------------|---------------|------------|
| Home lab, filtered (level 6+)      | ~30k           | ~240          | ~0-2       |
| Home lab, escalate-everything      | ~30k           | ~2,400        | ~0-2       |
| SMB ~10×, filtered (estimated)     | ~300k          | ~2,400        | ~20-30     |
| SMB ~10×, escalate-everything (estimated) | ~300k   | ~24,000       | ~20-30     |

Key observations from the table:
- **LLM-call volume tracks operating mode and raw volume**: filter aggressiveness determines how many alerts the LLM actually sees.
- **NOTIFY volume tracks raw alert volume, not LLM-call volume**: a 10× larger environment generates ~10× more genuinely-actionable security events regardless of how aggressively you pre-filter. The LLM still produces ~the same NOTIFY rate from a given real-world activity level.
- **LLM-call rate determines hardware sizing**; NOTIFY rate determines analyst load. They scale on different axes.
- SMB numbers are estimated by extrapolation from home-lab measurements. The pipeline's raw *capacity* to absorb SMB-scale volume is not in question — sustained load testing has run the full pipeline clean at ~34M alerts/day, with 12,000 LLM calls in the hour, far above any SMB — so what the SMB estimates project is the steady-state LLM-call and analyst load at that scale, not whether the pipeline can keep up.

At that scale, NOTIFY volume scales with alert volume — roughly **20-30 NOTIFY/day at steady state** (after tuning) and **50-100 NOTIFY/day pre-tuning** (the first 1-2 weeks of operation, extrapolating from this lab's measured 5-10/day pre-tuning rate). Note that this home lab's ~0-2/day floor is NOT a realistic SMB steady-state target: that floor was reached by hand-writing per-host note context for roughly a dozen hosts. Roles (`roles.json`) carry that context at SMB scale: write a role's expected behavior once and every host tagged with it carries the context into triage, instead of near-identical notes pasted host by host. Rule notes are still per rule and per host — there are no per-role rule notes yet — so some host-by-host tuning remains. The ~20-30/day SMB estimate allows for that, not a pipeline limit. At 5-10 minutes of analyst time per NOTIFY to actually investigate and respond, steady-state load is 2-5 hours/day of focused triage work — meaningful workload for a dedicated security analyst, but not overwhelming. Pre-tuning load could briefly reach 4-10 hours/day until rules and host notes settle, which is something to plan for in the rollout (consider running level-6-plus-filters from day one in SMB deployments rather than escalate-everything, since the 10× extrapolation assumes the tuned filter is in place). This is the scale at which jrSOCtriage's value proposition shifts from "hobby project that makes home lab alerts more legible" to "infrastructure that gives an SMB security analyst a usable, prioritized worklist."

The SMB *analyst-load and LLM-volume* figures are an extrapolation from home-lab measurements, not a direct SMB measurement — but the underlying pipeline throughput they ride on is demonstrated, not assumed: the full pipeline has been load-tested clean well above SMB scale. The extrapolation is about workload at scale, grounded in real throughput, not about untested capacity.

**Fail loudly, fail visibly.** When all LLM endpoints fail — or an endpoint answers without a parseable verdict — the pipeline emits a `VERDICT: FAILED` record with a structured reason. Operators can search Graylog for `gl2_llm_verdict:FAILED` and alert on rate. There are no silent failures.

**Anonymization is fail-closed.** When sending prompts to cloud LLMs, hostnames, IPs, usernames, and domains are mapped to aliases. If anonymization fails for any reason, the call is **refused** rather than sent in cleartext. Local LLMs (Ollama, llama.cpp) skip anonymization since the data never leaves the lab.

---

## A working example

During testing, jrSOCtriage was running on a host with a particular network driver state issue. A Suricata signature on the SPAN sensor caught failed three-way handshakes and forwarded the alert through Wazuh into the pipeline.

When that alert was enriched, the system logs Graylog returned for the host included NIC driver TX error messages — messages that Wazuh itself had no rule matching, so they would never have surfaced as alerts on their own.

The LLM, reading the Suricata alert (the 3-way handshake failures) alongside the host's system logs (the TX errors), produced a `NOTIFY` verdict identifying the NIC driver as the root cause of the failed handshakes.

**The system diagnosed its own host's hardware problem** — by correlating a network-layer alert with kernel-layer telemetry that no single tool had connected.

This is exactly the kind of cross-source correlation that takes a human analyst three or four pivots between tools. The pipeline produced it in one record, in seconds.

---

## Alert correlation

Triage judges one alert at a time. Since 1.2.2 jrSOCtriage can also look at alerts that arrive on one host within a minute as a group, and ask whether they are connected and whether they need attention together. The result is a record of its own, with a relationship (same activity, related, unrelated or insufficient evidence; benign or suspicious) and a verdict. It never changes what triage said about a single alert, and it isn't told what that was, so one alarming verdict can't color the next.

It is off by default because it adds LLM calls: about 20% in our lab, which triages everything. Correlation rules keep routine pairs, such as a domain controller's own logons and logoffs, from costing a call.

Two limits to know about. It looks at one host at a time, so the same activity spread over many hosts is not connected in this version. And like everything here, it judges what your sensors report: if nothing alerts, there is nothing to judge.

See `running_instructions.txt` → ALERT CORRELATION.

---

## Guardrails for LLM escalation

Not every alert needs an LLM verdict. The system provides several guardrails configurable via the web interface or directly in `config.json`:

- **Minimum rule level.** Only alerts at or above a configurable Wazuh rule level escalate to the LLM by default.
- **Always-include networks.** Critical networks (DMZ, domain controllers, VPN gateways) can be configured to always escalate regardless of rule level.
- **Always-include hosts.** Same idea, host-specific.
- **Per-rule overrides.** Specific noisy rules can be excluded; specific quiet rules can be force-escalated.
- **Deduplication windows.** Repeated alerts within the dedup window collapse into one for triage purposes. For rules that cover many different events (sudo, logins, Suricata), a different event is not a repeat; at most 5 different ones per rule and host are triaged in a window, so a storm stays contained.
- **Escalation conditions.** Per-rule conditions like "AbuseIPDB score > 50" or "count > 4× daily baseline" can override the default suppress.

These guardrails are not a replacement for Wazuh-side filtering. Wazuh remains the right place for hard, static noise removal. jrSOCtriage's guardrails handle the contextual stuff.

See `running_instructions.txt` and `rules_instructions.txt` for the full configuration reference.

---

## Quick start

Minimum viable deployment requires:

- A Linux host with Python 3.13 or 3.14. The pipeline and interface have been validated on Python 3.13 (currently running on the management host) and on Python 3.14 across two sequential host migrations during development (one host on Python 3.14, then a later host on Python 3.14.4).
- Network access to a Wazuh manager's `alerts.json` (local or NFS)
- A working Graylog instance with API access
- A Graylog GELF input configured to receive enriched alert records

Optional but recommended:

- Zeek with current and archived logs accessible
- ntopng with Lua REST API enabled
- Suricata feeding into Wazuh
- AbuseIPDB API key (free tier available)
- Either a local LLM (Ollama or llama.cpp) or a cloud API key (Anthropic/OpenAI/Gemini)

In this mode, jrSOCtriage will aggregate alerts with system logs and feed them back into Graylog without LLM triage. Adding LLM support unlocks the full pipeline.

`setup.sh` handles the Python venv for the web interface and initializes working state files. The repository ships with `*.json.sample` files (config, hosts, rules, users, domain, anonymization) as reference templates. On first run, `setup.sh` copies each sample to its working `.json` filename. The sample files remain in place after copying — they stay available as on-disk references for recovery scenarios. Rerunning `setup.sh` later checks for existing working files and skips the copy if one is present, so re-runs never overwrite operator changes.

After running `setup.sh`, see `getting_started.md` for the step-by-step setup walkthrough. The web interface (`interface.py`) is the recommended way to edit configuration once it's running. If a working file becomes corrupt, stop the relevant service, copy the corresponding `.json.sample` over it (for example, `cp hosts.json.sample hosts.json`), and restart. For `rules.json` specifically, an optional `rules.json.kevin` starter pack is also included — see `rules_instructions.txt` for what it contains and how to use it. See `running_instructions.txt` for full installation, systemd setup, and operational details.

---

## Sample output

The pipeline produces three verdict types: `NOTIFY` (act now), `NOTE` (worth tracking), and `SUPPRESS` (confirmed noise). Real verdicts from the production lab below (slightly trimmed for readability).

The first two samples come from the current recommended model, Qwen4-35B-A3B, and each is labelled with its quant and card. The samples after them predate Qwen4 and come from the earlier production configuration. Host names, account names and SIDs are replaced with placeholders.

The samples below show the verdict, summary, reasoning, and investigation steps. **The actual emails sent to analysts contain the full LLM prompt** — the complete Wazuh alert, all enrichment data (Graylog logs, Zeek flows, ntopng flows, AbuseIPDB/RDNS/Whois lookups), the host inventory and rule context that fed the verdict, and the LLM's full response. The analyst opening a NOTIFY email has every piece of evidence the LLM saw, not just the conclusion. The condensed format below is for readability in the README, not what the operator receives.

### NOTIFY — new local administrator, reconstructed from a registry artifact (Qwen4-35B-A3B UD-IQ2_XS, RTX 5080)

A deliberate test: a local account was created and added to Administrators. Wazuh's scheduled registry scan picked up the SAM change about an hour later as a low-level (5) "Registry Key Integrity Checksum Changed" alert, which on its own says nothing about accounts:

```
Host: Workstation2
Rule: [5] Registry Key Integrity Checksum Changed

VERDICT: NOTIFY
CONFIDENCE: MEDIUM

SUMMARY: A syscheck registry-integrity change on the SAM group key
(HKLM\...\Groups\00000201) at 22:42:06 is a side effect of a burst
of local account management on Workstation2 — creation of a "user1"
account, password reset, and membership changes in local and
Administrators groups.

REASONING: The registry mtime change (2025-04-24 → 2026-12-06T22:42:06)
matches the account-modification events to the second, so the syscheck
alert is a downstream artifact of the SAM write, not an independent
finding — the real signal is the account provisioning burst. The only
preceding logon in the window is a SYSTEM service logon (Type 5,
Workstation2$) at 22:41:42 with no interactive admin logon (Type 2/10)
shown, and the subject of every account event is "user1" (RID 1001)
creating/modifying accounts, so authorization cannot be established
from the logs alone. If "user1" is not an account you provisioned,
this is a local account creation plus Administrators membership change
(T1136/T1134-style persistence).

MISSING INFO:
- Whether you created/modified the "user1" account on Workstation2
  around 2026-12-06 22:42 UTC (this single fact decides the verdict).
- Which process/session performed the account creation (no
  process-creation data in the provided window).
Verification commands (run on Workstation2, PowerShell as admin):
1. Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordLastSet,PasswordExpires | Format-Table -AutoSize
2. Get-LocalGroupMember -Group Administrators | Select-Object Name,ObjectPrincipal,PrincipalSource
3. Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624;StartTime='2026-12-06T21:30:00';EndTime='2026-12-06T22:43:00'} | Where-Object {$_.Message -match 'Logon Type:\s+(2|10)'} | Select-Object TimeCreated,Message
If steps 1–2 show only accounts you recognize and step 3 shows an
interactive logon by you shortly before 22:42, downgrade to SUPPRESS;
if "user1" or an unexpected Administrators member appears, disable it
(Disable-LocalUser -Name user1), remove from Administrators
(Remove-LocalGroupMember -Group Administrators -Member user1), and
rotate credentials.
```

The alert itself was a checksum change on an opaque registry key. The model lined its timestamp up with the host's security log to the second, worked out that the real event was an account being created, enabled, given a password and added to Administrators, named the persistence technique, and gave the checks and the clean-up steps. One detail is wrong, and it is the pipeline's fault rather than the model's: the host-log lines are cut at a fixed length before the "New Account" field, so the model never saw the new account's name and took the creating account ("user1") for it. The verdict and the commands are still right; the first two commands would show the extra administrator immediately. Keeping the target fields of Windows security events is on the roadmap.

### NOTE — console unlock on a domain controller, read correctly (Qwen4-35B-A3B UD-Q3_K_XL, RTX 3090)

A first-ever Windows logon event (4624) on a domain controller for the built-in Administrator account:

```
Host: DC1
Rule: [3] Non network or service local logon.

VERDICT: NOTE
CONFIDENCE: MEDIUM

SUMMARY: A Windows 4624 Logon Type 7 (workstation/session unlock) event
fired on DC1 for the built-in Administrator account (RID 500),
originating from loopback 127.0.0.1 with workstation name DC1 — i.e.,
a local console/session unlock, not a remote access event.

REASONING: The event is self-contained and local: Source Network
Address 127.0.0.1, Source Port 0, Workstation Name DC1, Logon Process
User32 via svchost.exe, and the subject is just S-1-5-18 (SYSTEM,
Logon ID 0x3E7), which is the normal requestor for local logon events
— there is no remote initiator. The surrounding 1-minute window shows
only routine machine-account Type 3 logons with NULL-session subjects
(S-1-0-0) and immediate logoffs, and the Zeek window contains no inbound
RDP/WinRM/SMB to DC1 (only DNS from the second DC and outbound LDAP to
it), so there is no corroborating remote access path. It is not
dismissible as documented noise because the DC1 inventory notes only
cover AD replication and GeoIP-enrichment DNS — an interactive
Administrator unlock session on a domain controller is not an expected
pattern for this host and should be confirmed once as the lab admin's
own console/session activity.

MISSING INFO:
- Whether the lab admin actually had a locked/disconnected session on
  DC1 at 23:12 UTC (console, VM console, or RDP reconnect) — this
  single fact resolves the alert.
- Whether any other interactive logon types (2/7/10/11/12/13) or
  explicit-credential logons (4648) occurred for Administrator on DC1
  in the preceding hours.
Verification commands (run on DC1 in PowerShell):
1. List all interactive/unlock logons for the last 24h to see if this
   is a one-off or part of a session pattern:
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddHours(-24)} |
    Where-Object { $_.Properties[8].Value -in 2,7,10,11,12,13 } |
    Select-Object TimeCreated, @{n='LogonType';e={$_.Properties[8].Value}}, @{n='User';e={$_.Properties[5].Value}}, @{n='SrcIP';e={$_.Properties[18].Value}} |
    Format-Table -AutoSize
2. Correlate the specific logon session and any lock/unlock
   transitions around the alert:
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4634,4648,4778,4779,4800,4801; StartTime='2026-12-07T22:30:00'; EndTime='2026-12-07T23:45:00'} |
    Where-Object { $_.Message -match '0x3bab66b|Administrator' } | Format-List TimeCreated, Id, Message
3. Check the RDP/local session manager log to see if a client ever
   connected to this session (an RDP reconnect would show a real
   client IP here, not 127.0.0.1):
  Get-WinEvent -LogName 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' -MaxEvents 100 |
    Where-Object { $_.TimeCreated -gt '2026-12-07T22:00:00' } | Format-Table TimeCreated, Id, Message -AutoSize
If step 1 shows this is the only Type 7 event and no RDP client IP
appears in step 3, treat as benign local session unlock and close. If
a Type 10/2 logon from a non-lab IP precedes it, escalate immediately.
```

This is the kind of Windows event a weaker model misreads. The Subject is SYSTEM and the source is 127.0.0.1, which can look alarming, but the model knew that SYSTEM is the normal requestor for a local logon and that Type 7 from loopback with User32 is a console unlock, checked Zeek for a remote path and found none, and still chose NOTE rather than SUPPRESS because an Administrator session on a DC isn't covered by the host notes. Its MISSING INFO commands filter on the exact logon ID from the event and end with a decision rule. The same alert on the same DC the next day, triaged on the RTX 5080 (UD-IQ2_XS), came back NOTE / MEDIUM with equivalent reasoning.

### NOTIFY — anti-forensic technique with concrete investigation path

A registry-modification alert on a workstation, escalated as anti-forensic activity:

```
Host: Workstation1
Rule: [5] Registry Value Entry Deleted

SUMMARY: A registry entry in the Background Activity Moderator (BAM)
for `wevtutil.exe` was deleted, which is a known technique for
hiding the execution of log-clearing utilities.

REASONING: The deletion of BAM entries for `wevtutil.exe` is a
specific indicator of anti-forensic activity (T1070.004) used to
erase the history of tool execution. While the associated registry
"Add" and "Change" events suggest routine system-driven registry
churn, the presence of a known log-manipulation utility in the
deleted path warrants immediate verification of log integrity.

MITRE: Defense Evasion, Impact (T1070.004)

MISSING INFO: Investigation is required to determine if
`wevtutil.exe` was actually executed or if event logs were cleared
around the time of the alert.
  Get-WinEvent -LogName Security | Where-Object {$_.Id -eq 1102}
  Check Sysmon/Security logs for recent wevtutil.exe process creation
  Review Windows Security and System logs for unexplained gaps in
  the event timeline
```

Note what the LLM did here: given the Wazuh alert (which already included the MITRE technique classification), the LLM explained *why* this particular registry path matters versus the surrounding benign registry churn, articulated the specific risk (log integrity verification), and produced concrete PowerShell to verify whether the suspected behavior actually occurred. The MITRE attribution came from Wazuh's rule metadata; the contextual reasoning and actionable investigation steps are what the LLM added on top.

### NOTIFY — actionable, immediate attention

Email subject and body produced for a Suricata-flagged inbound connection from a blacklisted external IP to a DMZ web server:

```
Host: dmz-web-01
Rule: [3] Suricata: Alert - SURICATA Applayer Detect protocol only
      one direction

SUMMARY: A blacklisted external IP attempted a connection to the DMZ
web server with significant protocol discrepancies (detected as HTTP
by Suricata and RDP by ntopng), resulting in a TCP reset.

REASONING: The source IP is blacklisted and the protocol mismatch is
characteristic of a scanning or fuzzing attempt targeting the web
service. While Zeek logs a connection reset (RSTO), the presence of
a known-malicious actor with application-layer anomalies on a DMZ
host requires verification that the web service is not being
successfully probed or bypassed.

MISSING INFO: Web server access and error logs are required to
determine if the malformed request reached the application layer or
was dropped by the web server.
  sudo tail -n 50 /var/log/nginx/access.log
  sudo tail -n 50 /var/log/apache2/access.log

BASELINE: Last hour: 1 (avg 0.54/hr) | Last 24h: 8 (avg 12.91/day)
          | Last 7d: 84
```

Note the cross-source correlation: Suricata's protocol detection, ntopng's L7 label disagreement, AbuseIPDB's blacklist hit, and Zeek's connection state all feed into one verdict with concrete investigation commands.

### NOTE — operational issue worth tracking

A Windows Error Reporting alert on a domain controller:

```
SUMMARY: Windows Error Reporting on Domain_Controller indicates a recurring
failure in the Windows Update/Store Agent scanning process
(Error 80248007).

REASONING: The error code 80248007 and the high volume of `.etl`
logs indicate a functional failure of the Windows Update client
during a routine scan. No malicious activity is present, as network
flows are limited to legitimate DNS and known service infrastructure
(Google, Akamai), but the failure indicates a maintenance issue on a
critical host.

MISSING INFO: The specific cause of the update failure within the
Windows Update operational logs.
  Get-Service wuauserv
  Get-WindowsUpdateLog
```

This kind of operational-but-not-urgent signal is exactly what the `NOTE` verdict exists for. A traditional SOC alert pipeline would likely surface this as a generic "Windows Error Reporting" alert with no useful context. The LLM connected the error code to its specific failure mode, ruled out malicious activity using the network evidence, and produced PowerShell commands to investigate further.

### SUPPRESS — confirmed noise with traceable reasoning

A `netstat listening ports` change alert on a hypervisor:

```
VERDICT: SUPPRESS
CONFIDENCE: HIGH
SUMMARY: Port listening state changed due to cupsd process ID change
(312009 -> 340130), a benign artifact of service restart on a
hypervisor running automatic unattended updates.

REASONING: The only substantive difference between previous and
current netstat output is cupsd's PID change on TCP 127.0.0.1:631.
All other listening ports remain identical. Host is documented as a
hypervisor running automatic unattended updates, making service
restarts expected. The alert has fired 3 times in 13 days
(0.56/hr baseline), consistent with periodic service lifecycle
events. No suspicious ports opened, no external listening services,
and no corroborating evidence of compromise in Zeek flows (normal
DNS, HTTP to Ubuntu connectivity-check, internal syslog) or host
logs (only libusb and WiFi driver messages).

MISSING INFO: None.
```

The `SUPPRESS` verdict cites specific evidence: the exact diff (cupsd PID), the host's documented role (hypervisor with auto-updates), the baseline frequency, and the absence of corroborating evidence. That citation discipline is enforced by the prompt template — the LLM is required to show its reasoning, not just state a conclusion. Suppressed alerts remain searchable in Graylog with full reasoning attached.

---

## LLM support

Five LLM types are supported: Ollama, llama.cpp, Anthropic, OpenAI, Gemini. Endpoints can be combined with fallback or round-robin strategies, with automatic retry on transient cloud-API errors.

### Models tested — what works, what doesn't

The single most important configuration decision for this project is which LLM you point at it. Triage quality varies enormously across models, and a model that produces confident-sounding wrong answers is **operationally worse than no triage at all** — it consumes analyst attention without earning it, and erodes trust in the pipeline's verdicts as a whole.

**Tested and recommended:**

| Model | Setup | Notes |
|---|---|---|
| **Qwen4-35B-A3B (Unsloth UD-Q3_K_XL via llama.cpp)** | Local, RTX 3090 / 4090 / 5090 (24GB+ VRAM) | **Current recommended local model and production daily driver since December 2026.** Noticeably better triage than gemma4:26b in a similar VRAM footprint: reads Windows event semantics correctly (logon types, subject vs. new-logon account, SYSTEM-requested logons), aims its MISSING INFO commands at the exact logon ID, registry path or service in front of it, and when host notes don't cover an event it says so and asks the one question that would resolve it. 25-hour production sample on an RTX 3090 (1,298 calls, 45s timeout): median 7.4s, mean 8.0s, p99 18.5s; 1 timeout (0.08%). Genuinely hard alerts (SAM registry changes, account management, domain-controller logons) take 30-45s, so set this endpoint's timeout to 45s. Verdict text runs longer than gemma4's (typically 1,000-2,500 characters) because MISSING INFO carries concrete commands. Needs ~11 GB of free system RAM on the LLM host for the per-layer embedding tensors (`-ot per_layer_token_embd=CPU`). Exact launch command in `running_instructions.txt` → MODEL SELECTION. |
| **Qwen4-35B-A3B (Unsloth UD-IQ2_XS via llama.cpp)** | Local, fast 16GB card — RTX 5080 tested | The 16GB option. Ran round-robin against the 3090 above on the identical alert stream for 25 hours (1,294 calls): median 5.9s, mean 6.6s, p99 15.1s; verdict decisions equivalent to the 3-bit quant. 3 timeouts (0.23%) at 45s — the 2-bit quant occasionally "runs away" on an ordinary alert (thousands of tokens) that the 3-bit quant finishes in 10-15s — plus 1 parse failure from an undersized context window (run `-c 32768` or more). Sound as a 16GB-only primary, a second round-robin card, or a fallback, ideally with cloud fallback behind it. RTX 5070 Ti, 4080 Super and 4080 have similar memory bandwidth and should behave similarly but are **untested**; slow 16GB cards (e.g. RTX 5060 Ti 16GB) are not recommended. On Windows, set the NVIDIA driver's CUDA Sysmem Fallback Policy to "Prefer No Sysmem Fallback" — see `running_instructions.txt`. |
| **Qwen4-35B-A3B UD-Q3_K_XL with thinking off (1.2)** | Local, 24GB+ VRAM | **Recommended for most local deployments.** About twice as fast as thinking on (11-hour overnight run, 976 calls: p50 3.7s, p95 4.2s, p99 4.9s; NOTE 0.7% on a quiet network — an earlier 3h51m run, while network changes were being made, had 3.0%). Sorting into NOTIFY / NOTE / SUPPRESS defensible; on a 17-alert replay set it had 1 real miss, and about half its investigation commands were useful (12 of 23; 3 misleading). With thinking on (the rows above) it is the better investigator — what this project runs in its own lab. **The 16GB UD-IQ2_XS quant needs thinking on** — with thinking off it failed our quality check. |
| gemma4:26b (Q4_K_M via ollama) | Local, RTX 3090 / 4090 / 5090 (24GB+ VRAM) | **Validated alternative — lower triage quality than Qwen4-35B-A3B, but reliable.** Production daily driver from April 14 to early December 2026. Steady-state rate ~2,400 LLM calls/day in escalate-everything mode at current tuning. 4,895-call production sample: mean 15.0s, median 14.0s, p95 22.8s, max 59.6s, min 7.3s. Consistent multi-section synthesis across host inventory, alert content, and network evidence. Q4_K_M is the ollama default; confirm with `ollama show gemma4:26b`. Developer note for forks: do NOT add `num_predict` to the ollama options block for thinking-capable models — doing so caps the reasoning budget and produces empty responses on a small fraction of calls. The same principle applies to llama.cpp's `max_tokens` (see thinking-model section below). |
| gemma4:26b (Q4_K_M via llama.cpp) | Local, RTX 3090 / 4090 / 5090 (24GB+ VRAM) | Same model, same quantization, validated against the same prompts. **Faster than ollama on identical workload across every percentile** — 93-call one-hour production sample at --parallel 4: mean 11.4s, median 11.2s, p95 16.6s, max 21.1s, min 6.9s. Mean ~24% faster, p95 ~27% faster, max dramatically tighter (21.1s vs ollama's 59.6s). Caveat: sample sizes are uneven (4895 vs 93) — llama.cpp's window may not yet have caught a worst-case outlier comparable to ollama's. Same quality and parse stability as ollama. Requires `/v1/chat/completions` endpoint (not `/v1/completions`). See running_instructions for the verified launch command. |
| Claude Haiku 4.5 (`claude-haiku-4-5-20251001`) | Anthropic API | Validated. ~4.5 sec/call against jrSOCtriage's 13-21k character prompts. **Highest-quality triage output observed in this project** — verdicts averaged about one more concrete recommended action per NOTIFY (sometimes an investigative next step, sometimes a remediation step) than the pooled average of GPT-4.1 mini, local gemma4:26b, and Gemini 3 Flash Preview, i.e. more thorough, more actionable output (it even edges out the local daily-driver gemma4 on actionable depth). This comparison predates Qwen4-35B-A3B, which has not been measured against Haiku the same way. Choose Haiku when triage-output quality is the priority; choose GPT-4o mini when cost is (see below). |
| GPT-4.1 mini (`gpt-4.1-mini`) | OpenAI API | Validated in 1.1 — **no longer recommended.** Slightly better than GPT-4o mini at sorting alerts and at instructions, and slightly slower (1.1 clean sample: ~2.1s median, 15 calls). Like GPT-4o mini, it has had days when calls suddenly take about twice as long, all day, for days on end, so its speed can't be relied on. GPT-6 Luna with reasoning off is the 1.2 cloud recommendation. |
| GPT-4o mini (`gpt-4o-mini`) | OpenAI API | Validated in 1.1, when it was the recommended default cloud endpoint — **no longer recommended.** Its speed is no longer consistent: it has had days when calls suddenly take about twice as long, all day, for days on end, so it can't be relied on to be consistently fast any more. On fast days or slow, its investigation commands are not good. It was faster than GPT-4.1 mini, which was slightly better at sorting and instructions. In our experience — not measured — it marks slightly too many alerts NOTIFY and slightly too few NOTE. It still sorts alerts and is cheap per call (measured ~$0.0007/call in 1.1; $0.15/1M input, $0.60/1M output as of mid-2026), but GPT-6 Luna with reasoning off is now as fast at the median and gives better instructions. 128k context, 16k max output. |
| **GPT-6 Luna (`gpt-6-luna`) with reasoning off (1.2)** | OpenAI API | **Recommended cloud model.** Reasoning is off by default for Luna since 1.2. 21h43m run, 2,209 calls: p50 1.8s, p95 3.9s, p99 9.2s; NOTE 4.4%. Of 16 scored alerts, 9 right, 6 defensible, 1 wrong, no wrong SUPPRESS; 15 of 26 investigation commands useful, 2 misleading — the best instructions of the cloud models tested, second only to local Qwen4 with thinking on. Timeout 35s: with reasoning off no call has reached it in our testing (the long slow tail is with reasoning on). |
| **Claude Haiku 5.5 (`claude-haiku-5-5`) with thinking off (1.2)** | Anthropic API | **High-volume option.** Thinking is off by default for Haiku 5.5 since 1.2. 21h15m run, 2,166 calls: p50 2.1s, p95 3.3s, p99 3.9s — the tightest slow tail of the cloud models tested, so it needs the fewest workers. Fast, sound sorting (errs toward NOTE, never a wrong SUPPRESS in the scored set), but its investigation commands are often misleading (5 useful, 3 misleading of 18). **Not recommended with thinking on:** it marked about a third of its calls NOTE and 8% NOTIFY (100 calls). |
| GPT-6 Luna (`gpt-6-luna`), default reasoning | OpenAI API | Validated (December 2026). ~1,800 calls in a full day as this lab's endpoint, 1 call over 30s (~0.06%) — a failure rate similar to Qwen4 on the 3090. Routine calls run ~2s like GPT-4o mini, but harder alerts have a much longer tail, so give it a timeout above 30s. Measured ~$0.000814/uncached call on this project's prompts — about 16% more than GPT-4o mini despite a lower list price ($0.10/1M input, $0.50/1M output as of December 2026); cached input is billed at a tenth of the input rate, but jrSOCtriage's prompts never hit the cache, so plan on the uncached figure. Somewhat more NOTE-prone than the other models here (flags more "worth fixing eventually" items) — the main finding at this setting. Its investigation commands were not scored at default reasoning, so we can't say how they compare with reasoning off. Superseded in 1.2 by reasoning off. |
| Gemini 3 Flash Preview (`gemini-3-flash-preview`) | Gemini API | Validated in 1.1. In our 1.2 checks Gemini 3.8 Flash was only usable in a pinch and Gemini 3.5 Flash-Lite failed (see Tested and NOT recommended). Higher per-token cost than 2.5 Flash but worth it for the reliability gap. Preview models can have behavior changes between revisions. |
| GPT-4o (`gpt-4o`) | OpenAI API | Validated. Worked well, less cost-effective than gpt-4.1-mini. |

**Tested but availability-limited:**

| Model | Setup | Issue |
|---|---|---|
| Gemini 2.5 Flash (`gemini-2.5-flash`) | Gemini API | Produces correct triage output when it works. However, even at paid tier this model 503s frequently — Google routes Flash traffic onto shared/burstable capacity that does not guarantee per-request availability. Observed periods of being effectively unusable for stretches of minutes to hours. Pipeline retry/fallback handles this, but if Gemini Flash is your only cloud option, expect intermittent reliance on whatever else you've configured. Prefer `gemini-3-flash-preview` or use a non-Gemini cloud endpoint. |

**Tested and NOT recommended:**

| Model | Setup | Failure mode |
|---|---|---|
| Gemini 3.5 Flash-Lite (`gemini-3.5-flash-lite`), 1.2 testing | Gemini API | The fastest model tested (p50 ~1.0s), but it suppressed all 17 alerts of our replay set, including at least five that should have been NOTEs. |
| Gemini 3.8 Flash (`gemini-3.8-flash`), 1.2 testing | Gemini API | Marginal — use only if you have to. Thinking can't be turned off, so it is slow (replay median 7.5s, up to 23s), and it suppressed a change to a laptop's SAM registry hive and an administrator logon with no source on a domain controller. Both Gemini models tend to treat a plausible benign explanation as confirmed. |
| Qwen4-35B-A3B UD-IQ2_XS (2-bit) with thinking off, 1.2 testing | Local, 16GB GPU | Suppressed administrator console unlocks on a domain controller that the site's admin note did not cover. The 2-bit quant needs thinking on. |
| phi-4 14B (any quantization) | Local, 16GB GPU | Ignores host inventory notes; reasoning often addresses the wrong question entirely (e.g., describing network traffic when the alert is about authentication); generic "looks normal" reasoning regardless of alert content. |
| gemma4:26b (Q4_0, Q3_K_M, or lower) | Local, 16GB GPU | Heavy hallucination, escalates routine activity as suspicious. Q4_K_M (the ollama default) IS the validated configuration; aggressive quantization below that breaks reasoning. This limit is gemma4-specific — Qwen4-35B-A3B's Unsloth dynamic quants hold up at Q3 and IQ2_XS (see above). |
| OpenAI nano models (any `*-nano` tier, e.g. `gpt-4.1-nano`) | OpenAI API | No OpenAI nano model produced output of high enough quality for reliable triage — reasoning too shallow/inconsistent for the multi-source synthesis triage requires. The nano tier is below the quality floor for this task; use GPT-4o mini (the cheapest tier that IS validated) instead. |
| Any model via free/cheap-tier cloud APIs (e.g., gemma4:31b on Gemini free tier) | Cloud API | Free and cheap-tier cloud APIs frequently impose silent prompt-context limits well below the model's advertised capacity. When prompts exceed that hidden limit, the API truncates without warning — the model then generates output based on partial input, including hallucinated values that look plausible (invented IPs matching the host inventory shape) and broken response format (missing VERDICT/CONFIDENCE/SUMMARY structure). **The failure is the API's silent truncation, not the model's reasoning.** Diagnostic symptom: hallucinated context-shaped values plus missing structural output. Operators seeing this should reduce `sources.graylog.context_window_minutes` to shrink prompts, move to a paid tier with documented larger context windows, or use a local model. |

**The pattern:** smaller models, and even larger models on quantization or context budgets too tight to handle real triage prompts, do not produce output worth shipping to an analyst. **Do not run jrSOCtriage with a small model just because it fits comfortably on a 16GB GPU** — the validated 16GB option is a large model (Qwen4-35B-A3B) squeezed with a carefully built quant, not a 16GB-sized model, and how far any model can be quantized has to be validated per model. And **do not assume "paid API access" means your prompts will fit** — verify by checking that responses follow the documented VERDICT/CONFIDENCE/SUMMARY/REASONING/MISSING INFO structure.

### Rate-limit headroom and deployment sizing

All three validated cloud providers have RPM headroom for home-lab scale. The meaningful differentiator is **maximum sustainable LLM escalations per day** before hitting the rate-limit ceiling:

| Provider | Tier 1 RPM | Max LLM escalations/day | Tier 1 TPM (token cost ceiling) |
|---|---|---|---|
| OpenAI gpt-4.1-mini | 500 | **720,000** | 200,000 |
| Gemini 3 Flash Preview | 150 | 216,000 | not header-exposed |
| Anthropic Haiku 4.5 | 50 | 72,000 | 60,000 combined |

(RPM × 60 × 24, assuming sustained throughput at the documented ceiling. These extreme volumes are cloud-provider rate-limit ceilings, not benchmarked sustained rates; a future load-harness campaign will replace them with measured numbers.)

**Plan for the ceiling at 60% utilization**, not 100%. Alert traffic is bursty — a single triggering event (login storm, scanner sweep, service flap) can spike multiple alerts into the LLM queue within seconds. Sustained operation at 100% leaves no headroom for these bursts and will produce rate-limit failures during exactly the events that most need triage. The 60% guideline gives roughly 1.67× burst capacity:

| Provider | Recommended sustained max LLM escalations/day (60% of ceiling) |
|---|---|
| OpenAI gpt-4.1-mini | **432,000** |
| Gemini 3 Flash Preview | 129,600 |
| Anthropic Haiku 4.5 | 43,200 |

For reference, this README's home-lab baseline runs ~2,400 LLM escalations/day in escalate-everything mode — far below all three recommended sustained maxes. The ceiling matters at SMB scale where alert volume and host inventory grow with deployment size. TPM is the secondary constraint and is more cost-shaped than performance-shaped — it governs how much spend you can burn through before being rate-limited at Tier 1 budget caps.

### Recommended deployment configurations

**Home-lab (recommended):** local Qwen4-35B-A3B on llama.cpp as primary — UD-Q3_K_XL on a 24GB+ GPU, or UD-IQ2_XS on a fast 16GB card — with its endpoint timeout at 45s and a validated cloud model as fallback. On an RTX 3090 the cloud endpoint catches roughly 1-2 alerts per day at this lab's ~2,400 calls/day (about 3-4/day on the 16GB IQ2_XS quant), so fallback costs around a dollar a year or less on GPT-6 Luna or GPT-4o mini. On the 24 GB card, thinking Off is about twice as fast; thinking On gives the best investigation. On the 16 GB IQ2_XS quant, keep thinking On. Since 1.2, burst mode can also send alerts that back up behind a slow local call to the cloud endpoint during a surge.

With two local GPUs, use the Round Robin with Fallback strategy (1.2) with one endpoint per llama-server (max concurrent 1 each) and the cloud model marked Round-robin fallback: calls alternate between the cards, a failed call is retried on the other card, and the cloud model is used only when both fail. (Plain `round_robin` puts every enabled endpoint, the cloud one included, in the rotation.) This project ran an RTX 3090 (Q3) and an RTX 5080 (IQ2_XS) in plain round robin, without a cloud endpoint, for a full day with near-zero queueing.

**Validated alternative:** gemma4:26b (Q4_K_M, the ollama default quantization) on a 24GB+ GPU — lower triage quality than Qwen4, but reliable, and the only validated option on Ollama. Either ollama or llama.cpp as the local engine — both validated, identical verdict quality. The choice involves a real tradeoff:

- **Ollama** is easier to set up and operate, gentler on the GPU (moderate sustained thermal and memory bandwidth load), with a measured 1-2 FAILED per day in this project's reference deployment. Cloud fallback cost at that rate: approximately $1/year on GPT-4.1-mini (measured at $0.0023/call against this project's full-fat prompts; other validated cloud models priced separately).

- **llama.cpp** is ~25-30% faster per call (mean ~11s vs ~15s), at the cost of more setup work (build from source, manage the server process, response-handling quirks documented in `running_instructions.txt`). Tighter scheduling — no idle recovery windows between calls — produces higher sustained GPU thermal and memory bandwidth load than Ollama, which may produce more FAILED-to-converge events on hardware with limited thermal margin. This project's reference deployment has observed 1-10 FAILED per day on llama.cpp across different conditions on consumer-grade hardware (RTX 3090). Cloud fallback cost at the upper end of that range: approximately $8/year on GPT-4.1-mini (measured rate; other validated cloud models priced separately). Still trivial against the per-call latency improvement.

For the cloud fallback, **GPT-6 Luna with reasoning off** is the 1.2 recommendation (the default for Luna since 1.2): median ~1.8s and the best instructions of the cloud models tested (second overall to local Qwen4 with thinking on) — give it a timeout above 30s for its slow tail. **Claude Haiku 5.5 with thinking off** has a tighter tail and suits high volume, with weaker investigation. GPT-4o mini, the 1.1 recommendation, is no longer recommended: its speed is no longer consistent from day to day, and its investigation commands are not good. **Gemini is not recommended in 1.2** (see the models table).

Any of these local setups paired with cloud fallback produces effectively 100% reliable verdict production at near-zero cloud cost. For gemma4, the cost difference between engines ($1 vs $8/year on GPT-4.1-mini at measured rate) is negligible against the operational characteristics. Pick Ollama for simplicity and lighter GPU stress; pick llama.cpp for faster happy-path latency if your hardware can sustain it. Anonymization is applied automatically to anything sent to the cloud endpoint.

**Why local-primary, not cloud-primary at home-lab scale:** beyond cost, local inference protects against the silent prompt-truncation failure mode documented above. Cloud APIs do not currently provide a reliable way to detect that your prompt was truncated before the model generated output; you only see the symptoms after the fact. Local engines process the prompt you sent.

**SMB scale (50-500 endpoints, ~2,400-12,000 LLM escalations/day with appropriate filtering applied — see running_instructions.txt sizing math):** local-primary with cloud fallback remains the most cost-effective configuration if LLM call rate after filtering stays within local capacity (single RTX 3090 sustained: ~3 calls/min operational ceiling on gemma4, ~4,000-5,000 calls/day, and roughly 1.4× that on Qwen4-35B-A3B; a second local GPU in round robin or multi-worker local extends this further). With GPU inflation pushing dedicated cards up, a cheaper fast 16GB card (such as the RTX 5070 Ti) running the 2-bit Qwen4 quant with thinking on is the lower-cost way to add local capacity. Cloud-primary is the right choice when filtered call rate exceeds local capacity, when no local GPU is available, or when operational simplicity outweighs cost. At cloud-primary configurations, 1.2's recommendation is GPT-6 Luna with reasoning off, or Claude Haiku 5.5 with thinking off for the highest volumes (its tighter slow tail needs fewer workers). Check each provider's rate-limit tier against your peak call rate; OpenAI's auto-tier-up behavior grows your ceiling with sustained usage, while Anthropic may require an explicit tier upgrade sooner. Size resident workers for your average load and turn on burst mode for the peaks (see `running_instructions.txt` → HOW TO SIZE WORKERS FOR YOUR DEPLOYMENT). **Load testing against your environment is strongly recommended before production deployment — the SMB-scale numbers above are derived from extrapolation of validated home-lab measurements. The synthetic load harness that ran the May 2026 tests exists; what remains future work is a broader validation campaign across SMB-shaped host counts and worker configurations, so treat the SMB figures as extrapolation until you've measured your own deployment.**

**Quick start / no local hardware at home-lab scale:** GPT-6 Luna with reasoning off as primary, no local LLM — the 1.2 recommendation (Claude Haiku 5.5 with thinking off for very high volume). GPT-4o mini is no longer recommended (its speed is no longer consistent).

For evaluating the project, or for deployments without local GPU capacity, a cloud-only configuration works. GPT-6 Luna with reasoning off is the 1.2 recommendation (see the models table for the others).  At typical home lab volumes with default filtering (rules engine active, dedup at 240 seconds, min_rule_level at 6, ~240 LLM calls/day at this lab's raw alert volume), expect roughly $200/year in API cost on GPT-4.1-mini (measured at $0.0023/call against this project's full-fat prompts of 13-21k characters with full enrichment). GPT-6 Luna, at ~$0.000814/uncached call (measured with full reasoning; with reasoning off, the 1.2 default, probably 15–30% lower — an estimate, not yet measured), brings the same ~240 calls/day filtered volume to roughly $70/year (GPT-4o mini, ~$0.0007/call, roughly $60/year — but it is no longer recommended, as its speed is no longer consistent). Claude Haiku 4.5 and Gemini 3 Flash Preview have not been measured at the same prompt sizes by this project — their pricing differs per provider, so verify your specific provider's per-token cost for your expected volume. Anonymization should be enabled. Cloud-as-primary at full firehose ("escalate everything" mode, ~2,400 LLM calls/day at this lab's raw alert volume) is significantly more expensive — roughly $2,000/year sustained on GPT-4.1-mini (or roughly $600/year on GPT-4o mini, ~$710/year on GPT-6 Luna) — so this configuration assumes disciplined filtering. Monitor verdicts for the truncation symptom (hallucinated values, missing VERDICT structure) and reduce `context_window_minutes` if observed.

**Privacy-sensitive deployments:** local primary only, no cloud fallback.

Operators who don't want any alert data leaving their network even with anonymization should run local-only. Accept the 1-2 FAILED verdicts per day as the cost of strict privacy (Qwen4-35B-A3B UD-Q3_K_XL on an RTX 3090 at a 45s timeout: 1 in 1,298 calls in this project's 25-hour test). A second local GPU in round robin gives failed calls somewhere to retry without any data leaving the network. Failover behavior is documented; FAILED states are not silent.

**Enrichment-only mode:** no LLM at all.

Set `llm.enabled: false` (or untick "Enable LLM triage" in the LLM Endpoints card) to run the pipeline without LLM verdicts. Alerts are still enriched with host inventory, IP reputation, geo, MITRE mapping, baseline frequency, Zeek and ntopng context, and shipped to Graylog with all enrichment fields. No LLM call is made and no email is sent. Useful when:

- Evaluating the enrichment value before committing to LLM cost
- A separate SIEM, SOAR, or analyst workflow consumes the enriched alerts and does its own analysis
- An MSSP arrangement where jrSOCtriage feeds an upstream system
- Privacy-sensitive environments where even local LLM inference is too much

Note: Graylog stream rules that filter on `_gl2_triage_complete:true` will not match in this mode. Stream rules need to key off other enrichment fields (e.g., `_gl2_abuse_score`, `wazuh_rule_level`, host/IP fields) instead.

### Estimating your own cost

Hardware prices have been swinging too fast to publish a fixed return-on-investment figure that stays true: GPU prices have moved as much as ~20% in a single week (one week the 5090 dropped while the 5080 rose), and at the time of writing a *used* RTX 3090 sells for more than its original launch price. Work it out from your own numbers instead. Your inputs are your daily LLM call volume and the quality level you want.

**1. Find your daily LLM call volume.** After a day or two of running, count triaged alerts in Graylog (`gl2_triage_complete:true`) or in the journal (`responded in`). For scale: this lab sends ~2,400 calls/day to the LLM in escalate-everything mode and ~240/day at level 6 with rule filters.

**2. Cloud cost per year** = calls/day × cost per call × 365. Measured cost per call on this project's full-enrichment prompts (13-21k characters):

| Model | Measured cost/call | List price per 1M tokens (input / output) | ~240 calls/day | ~2,400 calls/day |
|---|---|---|---|---|
| GPT-4o mini | ~$0.0007 | $0.15 / $0.60 (mid-2026) | ~$60/year | ~$600/year |
| GPT-6 Luna (default reasoning) | ~$0.000814 (uncached) | $0.10 / $0.50 (December 2026) | ~$70/year | ~$710/year |
| GPT-4.1 mini | ~$0.0023 | $0.40 / $1.60 (mid-2026) | ~$200/year | ~$2,000/year |

The GPT-4o mini and GPT-4.1 mini costs were measured in mid-2026 (1.1), and their prices may have changed since. The GPT-6 Luna figures were measured with its default reasoning. With reasoning off (jrSOCtriage's default for Luna since 1.2) it writes fewer output tokens, so the real cost per call is probably 15–30% lower — an estimate; we haven't measured it yet. A lower list price does not guarantee a lower bill — Luna's per-token price is below GPT-4o mini's, but with reasoning it costs more per call on these prompts. Plan from measured cost per call, and check the provider's current pricing page ([OpenAI API pricing](https://developers.openai.com/api/docs/pricing)) before you rely on any figure here. Your prompt sizes, and so your cost per call, depend on how much enrichment you enable.

**3. Local cost** = the card's price the week you buy + electricity. This lab measured **~0.85 Wh per triage** on the RTX 3090 with Qwen4 3-bit and thinking off (11-hour overnight run, December 2026: 976 calls, 74 W average card power, 1.8 kWh/day at that rate), including the time the model sits loaded between calls; an earlier measurement with thinking on gave ~1.1 Wh. Multiply by your calls/day and your electricity rate. Once calls get fast, about a third of the GPU's energy goes to sitting at clock after the work is done: the card holds about 105–120 W for roughly 15 seconds after each call before it drops toward idle (about 20 W), so a busier card costs less per triage. If the LLM host already runs around the clock for other reasons, the extra electricity is small. With a local primary, the cloud fallback adds only around a dollar a year (see *Recommended deployment configurations* above).

**4. Compare at the quality level you want.** Local Qwen4-35B-A3B gives clearly better triage than gemma4:26b, at no per-call cost. In 1.2 testing, local Qwen4 with thinking on gave the best instructions of any model, followed by GPT-6 Luna with reasoning off, the best of the cloud models; Claude Haiku 5.5 with thinking off had the tightest response times. Payback in years = card price ÷ (cloud cost per year − local electricity per year). Compare it with how long you expect the card to last under sustained inference; if the two are close, decide on data security and pricing independence rather than cost (see `running_instructions.txt` → LOCAL vs CLOUD).

### Hardware

Validated hardware for local primary:

- **RTX 3090 (24GB)** — The card the project's production data was generated on. Validated for sustained ~2,400 alerts/day with Qwen4-35B-A3B (UD-Q3_K_XL) and, before it, gemma4:26b at Q4_K_M/Q4_K_L quantization.
- **RTX 4090 (24GB)** — Faster than 3090 at the same workload.
- **RTX 5090 (32GB)** — best future-proofing.
- **RTX 5080 (16GB)** — validated with Qwen4-35B-A3B (UD-IQ2_XS) in a 25-hour round-robin test against the 3090; faster per call (median 5.9s vs 7.4s) with equivalent verdicts and a slightly higher timeout rate (see the models table).
- **RTX 5070 Ti, RTX 4080 Super, RTX 4080 (16GB)** — similar memory bandwidth to the 5080, so expected to behave similarly with the same quant. **Untested.**

16GB cards are viable only if they are *fast* 16GB cards running Qwen4-35B-A3B UD-IQ2_XS. Memory bandwidth sets generation speed, so slow 16GB cards (e.g. RTX 5060 Ti 16GB, ~448 GB/s) are not recommended — per-call latency would run well past the timeout guidance. Quantizing gemma4:26b down to fit on 16GB, and running smaller models that natively fit on 16GB, have both been tested and produce unacceptable verdict quality. The 16GB option also needs ~11 GB of free system RAM on the LLM host.

GPU inflation has made dedicated cards more expensive. The 2-bit Qwen4 quant (UD-IQ2_XS) is what lets a cheaper fast 16GB card — such as the RTX 5070 Ti — do the job, with thinking left on (the 2-bit quant needs it). Because thinking stays on, each call takes longer: about 5.9 s median on the tested RTX 5080, against about 3.7 s for the 3090's 3-bit quant with thinking off. So two fast 16GB cards in round robin handle about the same alerts per minute as one RTX 3090. GPU prices have been swinging by as much as ~20% from week to week, so this README doesn't quote card prices — check current pricing when you plan a purchase.

See `running_instructions.txt` → MODEL SELECTION for the full evidence base, cost methodology, and configuration guidance.

---

## Scale and limits

The development environment generates approximately 29,000-30,000 raw Wazuh alerts/day (with observed bursts up to ~43,000 on storm days). This project's home lab runs in escalate-everything mode (no Wazuh-side filtering, level 0+, everything sent to jrSOCtriage for development visibility) — deliberately atypical and chosen to stress-test the pipeline. The reason this mode is practical here is that the lab runs a **local LLM (Qwen4-35B-A3B on an RTX 3090; gemma4:26b before December 2026), so each escalation has no per-call cost** — escalating everything buys maximum visibility for free, which is exactly what you want when developing and characterizing the system. A typical deployment will not run this way: on a cloud LLM every escalation costs money, and even on a shared local GPU you may want to conserve capacity, so the sensible production posture is to filter — either upstream at Wazuh (min_rule_level, agent groups, rule exclusions) or with jrSOCtriage's own level-6 cutoff plus rules.json. In short, **escalate-everything is the lab's mode because its inference is free; filtering is the right default for anyone paying per call or sharing a GPU.** It is worth noting, though, that an organization with its own LLM capacity may run escalate-everything by deliberate choice rather than constraint: the low-severity visibility it preserves (see above) is exactly where low-impact config issues and stealthy, deliberately-below-threshold intrusion activity live — the signals reasonable severity filters drop by definition. After deduplication (configurable window, currently 240 seconds; was 30 seconds earlier in development), that drops to about 2,400 unique alerts/day reaching the LLM — a ~12:1 collapse ratio. In level-6-plus-filters mode (default min_rule_level=6 with populated rules.json and hosts.json), the same dedup-and-rules layering brings this down to roughly 240 alerts/day actually escalated to the LLM — a further ~10× reduction. A normal SMB deployment runs Wazuh-side filtering and would land at similar LLM volumes even at substantially higher raw alert volumes, because the Wazuh-side filters do the upstream heavy lifting that this project's lab deliberately skips. The dedup window is the dominant lever within jrSOCtriage itself: widening from 30s to 240s during development reduced LLM volume proportionally in both modes, because the additional collapses happened on high-frequency repeat-fire patterns (DC logon storms, AppArmor docker noise, etc.).

**Confirmed working:** sustained ~2,400 LLM-triaged alerts/day on a single Ollama node (gemma4:26b on RTX 3090) in continuous operation from April 14, 2026, and on llama.cpp (Qwen4-35B-A3B on the same RTX 3090) since December 2026. No backlog, no queue saturation. The dedup window was widened from 30s to 240s during development; this reduced LLM volume from ~4,000/day to ~2,400/day while the underlying raw alert volume (29,000-30,000/day) stayed constant. The lower number was not separately re-validated through a fresh sustained-load run — but the pipeline has been running continuously at the lower volume since the dedup change with the same hardware and no observed degradation.

**How far it goes:** "confirmed working" is a home-lab measurement, and the math says one card goes much further. This lab's ~20 hosts run escalate-everything: about 2,500 LLM calls a day, which keeps the RTX 3090 busy about 25% of the time with thinking on, or about 12% with thinking off. With minimum-level-5 filtering the same hosts would make about 250 calls a day — about 1.2% busy with thinking off. Running the card at 50% busy (the guideline in `running_instructions.txt`; 25% for comfortable headroom), that is about 40 times the load: roughly 800 hosts on one 3090. jrSOCtriage itself has been load-tested far beyond SMB volume (see the top of this README, and `running_instructions.txt` → WORKED EXAMPLE). We have every measured reason to believe a single 3090 would handle an SMB: the math supports it and jrSOCtriage passes all our simulations, but it has not been run in a real SMB deployment yet. 1.2's burst mode makes that story simpler still: surges no longer decide the size of the card. Size it for your steady-state load, add a cloud fallback, and turn burst mode on. When alerts back up behind the card during a surge, burst mode sends the overflow to the cloud and stands down once the queue clears. The card does the everyday work at no per-call cost, and you pay for cloud calls only during surges. Most storms are repeat fires that dedup absorbs before they reach the LLM anyway (see STORM TEST HISTORY in `running_instructions.txt`).

**Measured at SMB scale (December 2026):** one RTX 3090 (Qwen4 3-bit, thinking off, no anonymization) with burst mode to GPT-6 Luna (reasoning off, anonymization on), this lab's alert stream cloned 40 times (an ~800-host network), minimum rule level 5, one hour. Because of the way we test, there is no smooth alert baseline: every level-5+ alert arrives as a surge, the smallest being about 5% of the network alerting within about 2½ minutes. Real networks alert far more evenly, with a large surge only now and then. Result: 60,598 alerts (~1.4M a day), 440 LLM calls (~10,500 a day), nothing lost, no errors, timeouts or failovers, and the pipeline itself used 2.2% of one CPU core (measured inside a VM, like all our CPU figures) and 139 MB of memory. The largest surge — 240 alerts in about 6 minutes, peaking at 89 in one minute (representing about 30% of the network alerting at once) — never put the pipeline more than 32 seconds behind: the 3090 ran at full rate and handled 43% of it, burst mode sent the rest to the cloud, and burst stood down within a minute of the peak. A smaller surge (80 alerts in about 2½ minutes, representing about 10% of the network) split about evenly. Outside the surges the card carried 95% of the load, and the cloud was paid for only during surge minutes. Full numbers: `running_instructions.txt` → STORM TEST HISTORY.

**Storm handling:** alert storms — bursts of thousands of alerts in minutes, or days at multiples of baseline volume — have occurred many times in production. Only the very first one caused trouble, on a roughly week-old version of the system before the current defenses existed; it surfaced weaknesses in the original dedup design and directly motivated the `rules.json` engine (per-rule hourly caps) and the longer 240-second dedup window. Every storm since has been absorbed by the configuration without operator-visible degradation. Two reasons: storms are usually repeat-offenders (the same rule firing on the same host), which is exactly what dedup collapses before the LLM ever sees them — one observed 10,866-alert burst became a single LLM call; and the LLM stage normally runs with several times more headroom than steady-state load, so volume can multiply before it approaches saturation. The system has been run in "escalate everything" mode (every alert sent to the LLM) on a single local Ollama endpoint with no cloud fallback for an extended sustained run with throughput, dedup, email, Graylog shipping, and resource use all stable. It has not been formally stress-tested at peak rates beyond what production has organically produced — see running_instructions.txt for the full storm history and the measured load tests.

**Single-endpoint reliability under sustained load varies by local model and engine.**

**Qwen4-35B-A3B on llama.cpp (current reference, December 2026):** UD-Q3_K_XL on the RTX 3090 timed out on 1 of 1,298 calls (0.08%) over a 25-hour run at a 45-second limit — roughly 1-2 FAILED per day at ~2,400 calls/day without fallback. The RTX 5080 on UD-IQ2_XS, fed the identical alert stream, timed out on 3 of 1,294 (0.23%) plus one parse failure from an undersized context window. Two behaviours drive the slow tail, and both are reasoning, not thermal: genuinely hard alerts (SAM registry changes, account management, domain-controller logons) take 30-45 seconds on both quants, and the 2-bit quant occasionally runs away on an ordinary alert that the 3-bit quant finishes in 10-15 seconds. That is why the reference timeout is 45 seconds: at 30 seconds both cards would have lost 4 verdicts (0.31%), and the lost ones are the hard alerts. llama-server cancels a request when jrSOCtriage times out, so a timeout does not back up the calls behind it.

The gemma4:26b figures below are from the earlier reference deployment.

**Ollama (gemma4:26b, Q4_K_M default):** Continuous "escalate everything" operation on this project's RTX 3090 reference deployment produces roughly 1-2 VERDICT: FAILED records per day against ~2,400 LLM-triaged alerts/day below ~74°F office ambient, rising to ~4-5/day at ~74°F and above — a per-call failure rate of roughly 0.04-0.21%. The temperature correlation was narrowed down over a couple of days of investigation; warmer ambient pushes the GPU into thermal conditions that occasionally fail a local call. With cloud fallback configured these failed local calls fall back to the cloud endpoint rather than producing a FAILED verdict, so the operator impact is negligible — it shows up as a small increase in cloud calls on warm days, not as lost triage. Ollama's scheduler provides idle recovery windows between calls that keep GPU memory and compute stress moderate. The practical takeaway: local GPU inference is sensitive to ambient temperature; adequate cooling (or a cloud fallback) matters more than the raw failure numbers suggest.

**llama.cpp (same model, same quantization):** Same verdict quality and ~25-30% faster per-call inference (mean ~11s vs ~15s), but tighter scheduling — no idle recovery windows between calls. This produces noticeably higher sustained GPU memory bandwidth and thermal load than Ollama under continuous operation. On this project's reference hardware (consumer-grade RTX 3090), FAILED-to-converge rates have been observed from approximately 1 to 10 per day depending on ambient temperature and active operational load. Overnight at cool ambient: near zero. Daytime at warmer ambient under active use: substantially higher. The mechanism has not been fully isolated — potentially thermal margin, load-correlated GPU resource contention, model convergence variability, or some combination. Other operators with newer GPUs, better cooling, lower ambient temperatures, or different workload patterns should expect different rates.

**FAILED is by design a triage signal handled by the architecture, not a failure mode.** The alerts that exceed the per-call timeout are *by definition* the hardest — the ones where the local model's reasoning budget was insufficient to reach a confident verdict within the time budget. This is exactly where a smarter, faster cloud LLM adds the most value: a Haiku-tier or GPT-4.1-mini-tier model handles these in 4-6 seconds with a clean verdict. The cloud-fallback architecture isn't redundancy; it's *specialist escalation*. Local model handles the bulk efficiently; cloud handles the genuinely-hard cases at pennies per call. Operators running with cloud fallback configured should expect very few FAILED surfaced operationally (each is immediately covered by the failover); operators running single-endpoint should expect the per-day rate visible in Graylog (`gl2_llm_verdict:FAILED`) and alert if it climbs substantially.

**Cloud-LLM scaling potential (estimated, not measured at the specific worker counts below):** the 2,400/day figure above is anchored on local-LLM inference being the bottleneck at home-lab scale. With cloud LLM endpoints (Haiku-tier, measured at 4-6 sec/call against jrSOCtriage's 13-21k character prompts), the LLM stage stops dominating end-to-end latency. Reading the code and reasoning about the serial path per alert produces estimates of roughly 9-12 alerts/min sustained per worker, scaling to ~400-600/min at 50 workers before the standard Python build's one-core (GIL) limit or upstream API rate limits become the binding constraint. **These per-worker throughput numbers have not been verified by load testing at the worker counts shown.** End-to-end load testing has since confirmed the pipeline holds far above those early figures. The 1.2 load tests (December 2026) ran this lab's real alert stream cloned 1,000 times — about 23–24 thousand alerts a minute, **~34M alerts/day**, minimum rule level 5, cloud LLM — for an hour per run: every alert read was processed, with 0 failed and nothing pending at the end, including a 260-worker run that made 12,000 LLM calls in the hour (see `running_instructions.txt` → STORM TEST HISTORY). Earlier 1.1 testing ran clean to ~29.8M raw alerts/day in level-6 mode and ~6.8–7.2M/day in escalate-everything mode, with zero ingest loss and zero abandoned work (see `running_instructions.txt` → WORKED EXAMPLE). Those are whole-pipeline throughput results; the specific per-worker counts in the table below remain reasoned ballpark guidance, not directly measured at each worker count. (The load wasn't random JSON: the harness multiplies *real* alerts from the development environment across synthetic host identities, preserving real rule IDs and field shape, with timestamps spread over a configurable window so the load arrives over time rather than as one impossible same-timestamp burst. It exercises the whole pipeline — dedup, enrichment, Graylog round-trips, LLM, GELF shipping — the way real traffic would.) These per-worker estimates would be refined by a more extensive load-harness campaign across many worker counts, which remains future work. For most home-lab and small-team deployments, cost is the binding constraint long before throughput is — see `running_instructions.txt` → DON'T OVER-PROVISION for the cost/quality tradeoff.

**Where it actually fails:** on the standard Python build, GIL concurrency fails first — all of jrSOCtriage's Python work (ingest, dedup, enrichment, prompt building, shipping) shares one core, and when that core is full everything slows together. In 1.2 load testing it fails before any other part of the system. Adding workers doesn't help past that point and can lower capacity; the free-threaded build spreads the work across cores and lifts the limit (see `freethreaded_python.md`). **The database is not where it fails:** 1.2 testing ran on-disk SQLite at input peaking near ~84M alerts a day with zero lock messages (earlier, it also tested clean to ~30.9M alerts/day with the LLM off). Limits not reached in testing: upstream API stress (Graylog, ntopng), **Graylog round-trip throughput** (each Stream 2 alert both reads a context-window query from Graylog — up to ~100 messages, the larger flow — and writes back an enriched GELF record; when Graylog and jrSOCtriage are colocated this all goes via loopback and the network is essentially free, leaving Graylog's own query/ingest capacity as the constraint; for separate hosts on 1 Gbps the read-dominated round trip caps a single node around a few hundred thousand to ~1M enriched alerts/day, single-digit-million raw/day; 10 Gbps multiplies by ~10; multi-node Graylog clusters scale further), AbuseIPDB rate limits, and cloud LLM API rate limits. You do not need special storage for the database; on-disk is the recommended default. For larger installations today, pre-filtering at the Wazuh layer and adding workers remains the cleanest path. The built-in rules engine and decision guardrails handle most home-lab and small-business scenarios. The Graylog round-trip figures above are order-of-magnitude estimates that have not been load-tested; the biggest lever on the read side is the configurable context-window setting (default 30s each side of the alert, wider windows pull proportionally more per query), so measure your own deployment before making a sizing decision based on them.

**Not currently in scope:**

- Enterprise SIEM features: role-based access, distributed log management, compliance reporting, formal SLA support contracts. jrSOCtriage's throughput handles enterprise-scale alert volumes (load-tested well beyond hundreds of thousands of alerts/day) — what it lacks is the operational and organizational tooling enterprises expect from a SIEM platform.
- Adaptive burst capacity (queue-depth-aware cloud activation) — planned roadmap feature
- Hardware-token credential storage (keys can be stored encrypted with the systemd host key; see `running_instructions.txt` → Credential store)

---

## Known limitations

- **Credentials are plaintext in `config.json` until you move them to the credential store** (1.2.1): keys and passwords can be stored encrypted (systemd credentials) instead of in config.json, and they are no longer sent to the Config page. The store does not protect against root on the host. See `running_instructions.txt` → SECURITY: FILE PROTECTION and Credential store.
- **Failover is per-call**, not queue-depth-aware. If your local LLM is keeping up but slow, alerts queue serially rather than dispatching to cloud.
- **No native horizontal scaling.** Single-node design.
- **Designed for labs and businesses up to medium-sized.** In testing the pipeline handled substantially higher volumes than that; how much higher hasn't been mapped, since the goal was to establish what works rather than find the breaking point. Will operate beyond the designed scope but was not designed for it.
- **Authentication user management is terminal-based in v1.** First-run setup, adding users (`interface.py --add-user`), and password changes happen at the terminal. A web-based flow for these is planned for a future release.
- **Flat (no-roles-yet) auth model.** jrSOCtriage supports multiple administrator accounts, but treats every authenticated user as having full configuration access — there is no role-based separation between admin and standard users yet. The `role` field exists in the auth schema for forward compatibility but is not enforced. In practice this means it is fine for a team of administrators who all share full trust (each can see and change all config); what it does not yet support is differentiated roles — a read-only analyst, a config-only admin, scoped access per user. Role enforcement is on the roadmap for a later release. Until then, only grant accounts to people you would trust with full configuration access, since every account effectively has it.

---

## Tested environments

### Operating systems
- Ubuntu 25.10 (questing) — jrSOCtriage host VM
- Ubuntu 26.04 LTS — jrSOCtriage host VM
- Fedora 43 — LLM host running Ollama, and later llama.cpp (Qwen4-35B-A3B on the RTX 3090); also validated as a bare-metal jrSOCtriage host
- Windows 11 — LLM host running llama.cpp release builds (Qwen4-35B-A3B on the RTX 5080)

### Python
- Python 3.13 (current production on management host, Ubuntu 25.10)
- Python 3.14 and 3.14.4 (validated sequentially on two different hosts during development; required explicit resource lifecycle management — under 3.14.x, implicit cleanup of sqlite connections and sockets allowed file-descriptor accumulation in hot paths; see `running_instructions.txt` for FD lifecycle notes)
- Python 3.12 has not been formally tested. The codebase is unlikely to use 3.13-specific syntax, but no test runs have been performed on 3.12.

### Wazuh
- Wazuh manager 4.x with file-based alert output (`alerts.json`)

### Graylog
- Graylog 5.x with GELF UDP input
- Both HTTP and HTTPS endpoints supported

### Hypervisor / VM platform
- VMware (host VM for the jrSOCtriage management host)
- Bare-metal Linux and Windows 11 (LLM hosts)

### Network sensors
- Zeek 8.0.5 (current and rotated archive logs, two-path configuration). Older Zeek versions are likely fine — the integration uses standard log fields (conn.log, dns.log, ntlm.log) that have been stable for years. Newer versions have not been tested.
- Suricata: tested with whatever ships in the Ubuntu 26.04 LTS repository. Specific version not recorded. Older Suricata versions are likely fine — the integration reads Suricata alerts as Wazuh forwards them, not Suricata's native eve.json, so Suricata version drift is buffered by Wazuh. Wazuh does not map Suricata's severity to its rule levels (every Suricata alert is level 3); jrSOCtriage does, per signature, since 1.2.1.
- ntopng: tested with both 5.2.250226 Community build (older) and whatever ships in Ubuntu 26.04 LTS (newer). Specific newer version not recorded. The integration uses the Lua REST v2 API (`/lua/rest/v2/get/host/data.lua` and related endpoints). Very old ntopng versions that lack the v2 REST API will not work; v2-capable versions in either direction should work.

### LLM hardware
- NVIDIA RTX 3090 (24GB) — sustained ~2,400 alerts/day with gemma4:26b (Q4_K_M quantization) and with Qwen4-35B-A3B (UD-Q3_K_XL) local inference. Validated in continuous operation.
- NVIDIA RTX 5080 (16GB) — Qwen4-35B-A3B (UD-IQ2_XS) validated in a 25-hour round-robin test alongside the 3090.
- NVIDIA RTX 4090 (24GB) and RTX 5090 (32GB) — cards in the same VRAM class are expected to work.
- Other 16GB cards: only fast ones (RTX 5070 Ti, 4080 Super, 4080 — untested) are expected to work. See "Hardware" above.

### Production deployment shape
- 19-host segmented home lab
- Multiple VLANs (clients, Windows servers, Linux management, DMZ, attack/defend)
- Mixed Linux and Windows endpoints, Active Directory domain controllers
- WireGuard VPN, multiple network sensors
- ~29,000-30,000 raw Wazuh alerts/day → ~2,400 deduplicated → 0-2 NOTIFY + ~50-80 NOTE outcomes daily under "send everything to LLM" configuration (NOTIFY at the steady state reached after sustained tuning)
- Sustained over multi-day continuous runs

### Not yet tested
- Multi-tenant or multi-site deployments
- Sustained alert storms at peak rates substantially above one hour at the historical pre-fix volume — the specific reproduced storm was handled cleanly post-fix, but the upper bound has not been formally probed
- Loads materially above 2,400 LLM-triaged alerts/day on local-LLM-only deployments (single-3090 capacity has not been pushed beyond this since the dedup window change; earlier 4,000/day single-3090 escalate-everything operation pre-dedup-change is consistent with this hardware handling 2-4× the current rate, but has not been re-validated at higher rates with current code)
- Cloud-primary mode at scales above the home-lab volume (estimates exist but no load testing has been performed)
- Adaptive cloud burst capacity (planned roadmap feature)

---

## Documentation

- `getting_started.md` — step-by-step setup walkthrough after `setup.sh`
- `running_instructions.txt` — installation, systemd setup, operational reference, model selection, security guidance, troubleshooting
- `interface_guide.txt` — web interface reference, tab-by-tab field documentation
- `rules_instructions.txt` — rules engine configuration, per-rule overrides, escalation conditions
- `graylog_searches.txt` — useful Graylog queries for triaged alerts
- `config_instructions.txt` — config.json field reference
- `freethreaded_python.md` — running the pipeline on free-threaded Python (3.14t) for very large worker pools
- `faq.md` — frequently asked questions

---

## Author

Built by Kevin Lessek to solve a real workflow problem in his home lab, deployed and refined across 19 hosts over an extended development period. The project also serves as a portfolio piece, but the goal was the work, not the resume bullet point.

### Development approach

This project was developed using LLM-assisted coding in an iterative, module-by-module process — but the core discipline was function-by-function code audit with deliberate repetition. Every function in every module was reviewed against the actual deployed behavior, not just at first write but at multiple passes after weeks of production observation. Findings were captured as numbered pins, triaged for severity, and addressed in small focused batches. Modules that had been "complete" weeks earlier were revisited and re-audited as new patterns emerged from production data — silent coercion bugs, atomicity gaps, drift between docs and behavior. Each pass tightened the codebase further.

The result is a codebase where the same function may have been read carefully five or six times across the development period, each time looking for a different class of issue: correctness on first pass, error handling on second, boundary conditions on third, security posture on fourth, durability on fifth. This is slower than write-once development but produces meaningfully fewer surprises in production, which mattered for a project intended to run unattended on a security-critical pipeline.

The repetition was not busywork. Production behavior taught lessons that no amount of upfront design caught — a silent coercion bug in the configuration save path that turned a deliberate operator setting back into the default, a gap in storm tracking that motivated reworking the deduplication cache, drift in the restart UI between what was logged and what got displayed. Each surfaced after its respective module had been "done" and shipped. Going back through a module already in production with the perspective of "this is how it actually behaves under load" was where most of the v1.0 hardening came from.

---

## License

jrSOCtriage is released under a **custom source-available license**. See the `LICENSE` file in this repository for the complete terms.

**Quick summary** (the LICENSE file is authoritative — read it for the binding terms):

- **You may** use this software for personal, educational, or research purposes, and inside your own organization to protect your own systems, networks, employees, and data — even if your organization is a for-profit company. You may modify it for your own use, make backups (including encrypted backups), and maintain a private fork. Production deployment is permitted.
- **You may NOT** offer it as a hosted, managed, or SaaS service to anyone else, deliver SOC/MDR/monitoring or alert-triage services to other organizations using it, sell or sublicense it, embed it in any product or service you sell, publicly fork or republish it (on GitHub or elsewhere), or distribute your modified version outside your organization — without a separate commercial license.
- **Consultants and integrators** can install, configure, and provide initial setup of jrSOCtriage for a client at no additional cost, provided the client then runs it for their own internal operations. A commercial license is only required when a third party (such as an MSSP) operates the software on behalf of the client as part of an ongoing service.
- **Contributions** are not accepted at this time. Pull requests and patches will be closed without merge. You are welcome to fork privately for your own use and to suggest changes via issue reports.

This is not a standard open-source license. Before deploying jrSOCtriage in your environment, review the LICENSE file carefully. If your intended use is unclear, reach out before proceeding.

For commercial licensing inquiries: see the contact information in the LICENSE file.
