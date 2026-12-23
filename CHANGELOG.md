# Changelog

All notable changes to jrSOCtriage are documented here.

---

## [1.2.2] — 2026-12-23

**jrSOCtriage can now look at alerts together.** Triage judges one alert at a
time, and still does. Alert correlation adds a second question about the alerts
that arrive on one host within a minute: are these connected, and do they need
attention as a group? It is off by default, because it adds LLM calls.

**Dedup no longer hides a different event behind the same rule.** This is the
biggest change to dedup since 1.0. Dedup keyed on the rule and the host, so
two different sudo commands within a few minutes counted as one alert and the
second was never triaged.

**Upgrading from 1.2.1: check your LLM endpoint cards.** Two bugs on the Config
tab could change endpoint settings or move an API key to another card. See
Fixed and Upgrade notes.

### Fixed

- **A different event could be dropped as a repeat.** One example from our
  testing: a new account was created with sudo, and four seconds later it was
  added to the sudo group. Both are Wazuh rule 5402, so the second, more serious
  command was counted and never triaged. Dedup now also compares:

  | Alert | Also compared |
  |---|---|
  | sudo (5402, 5407) | user, target account and command |
  | SSH login (5715, 17101) | user and source address |
  | Windows logon (60106) | the account, when it is a person's |
  | Suricata | the external address |

  The same event repeated inside the window is still one alert. At most 5
  different ones per rule and host get their own triage in each window; after
  that the rest share one, so a storm can't turn into thousands of LLM calls.
  When that happens the Stats line in the log ends with `dedup_detail_limit=N`.
  In our lab this added 1 to 2% more LLM calls. `dedup_key` in Graylog, email
  and the database is unchanged. Other rules work as before.
- **API keys could end up on the wrong endpoint card (1.2.1).** Removing an
  endpoint card and then saving twice without reloading the page moved the
  keys of the cards after it, and the last one lost its key. A key could then be
  sent to another provider.
- **Endpoint cards could go back to old values.** Adding or removing an
  endpoint card put every card back to the values from when the page was
  opened, and the next save wrote them. Timeouts, models and priorities could
  change without notice.
- **Enter key… kept asking to save first** on a new endpoint card until the page
  was reloaded (1.2.1).
- **The Rules tab set a one-hour dedup nobody asked for.** A new rule started with
  a dedup silence of 3600 seconds, and a rule with none was shown as 3600 and saved
  that way. An empty field now stays empty and uses the global setting.

### Added

- **Alert correlation** (Config tab → Alert correlation; off by default, also on
  upgrade). This is an extra step, not a replacement: every alert is still triaged on
  its own, exactly as before. Then the alerts that arrived on one host inside a window
  (60 seconds, 4 alerts by default) also go to the LLM together, in one more call that
  asks whether they are connected.
  - It makes its own record with one of six labels (same activity or related,
    each benign or suspicious; unrelated; insufficient evidence) and its own
    NOTIFY / NOTE / SUPPRESS. It never changes the verdict of an alert in the group,
    and it isn't told what those verdicts were.
  - It works on one host at a time. The same activity spread over several hosts
    is not connected in this version.
  - Alerts below your triage level can take part, so correlation can see a
    pattern in alerts that would not be triaged on their own. Its own minimum
    level setting changes that.
  - **It costs LLM calls.** In our lab, which triages every alert, it added about 20%.
    The prompts hold several alerts, so models with a small context window may
    struggle. Groups and settings are read at start-up.
- **Correlation LLM and a backup.** Correlation can use its own endpoint, so it can
  run with thinking on while triage runs with it off. A second one answers when the
  first times out or fails. Without either, correlation uses the normal endpoints.
  **Keep thinking on for correlation:** with it off, all three models we tested
  missed things they caught with it on. If triage and correlation would share one local
  card, we recommend a cloud model for correlation. See running_instructions.txt.
- **Correlation rules** (Rules tab, `correlation_rules` in rules.json) keep routine
  pairs out of correlation. One rule ID: that rule never takes part. Two or more: they
  are left out when at least two of them are in the group. A group with fewer than two
  alerts left makes no LLM call. In our lab, one rule for a domain controller's own
  logons and logoffs removed about 70% of the calls.
- **Correlation emails.** NOTIFY and NOTE follow the same rules as triage emails. A group
  labelled suspicious is always emailed to the alert address, whatever its verdict
  and confidence. The subject carries the label and the word Correlation. You can
  get two emails about one incident: one for the alert, one for the group.
- **New Graylog fields.** Correlation records use `gl2_corr_*` fields and
  `gl2_corr_record:true`. Alerts that were looked at together carry
  `gl2_corr_candidate`. **Saved searches and alerts on `gl2_llm_verdict` show triage
  only;** add `gl2_corr_verdict` to see correlation too. See graylog_searches.txt.
- **run_summary.py:** verdicts, response times, output tokens and failures per
  endpoint, from the service's own log.

### Changed

- **What counts as local is now your network map.** For Suricata, a private address or
  any network listed in hosts.json is local; anything else is external.
- **Local endpoints on the same server share one queue.** Two cards that point at one
  llama.cpp or Ollama server no longer send it two calls at once, and waiting for a
  turn doesn't count against the timeout. If their Max Concurrent values differ, the lower one
  applies to both.

- **Documentation:** new sections on alert correlation, correlation rules, what counts
  as a repeat, and sizing correlation. Fixed: the readme said `always_include` networks
  bypass dedup (nothing does); config_instructions.txt said rules.json is picked up without a
  restart, and that a blank `note_address` falls back to `to_address` (a blank one
  means no NOTE emails).

### Tested

- One hour at 200 times our lab's alert volume with correlation on: 334,581 alerts
  (a rate of 8 million a day), 3,200 triage calls and 1,721 correlations. Every
  alert was accounted for, at 10% of one CPU core and under 0.5 GB of memory. The size
  is about 2,000 hosts with an agent plus 2,400 devices seen only on the network.

### Upgrade notes

1. **Check every endpoint card:** model, timeout, priority, and **Test endpoint** for
   the key. If you removed a card in 1.2.1, treat a key that was on the wrong card as sent
   to that provider, and replace it.
2. **Check your rules for a dedup of 3600** you didn't choose. Clear the field to use the
   global setting.
3. **If you use public addresses inside your network,** list those networks in hosts.json.
4. **Turning correlation on:** start with the defaults and look at a day of
   `gl2_corr_record:true` in Graylog before you add correlation rules.

---

## [1.2.1] — 2026-12-20

**Suricata alerts are now handled per signature.** Wazuh files every Suricata
alert under one rule, 86601, at one level, 3, whatever the signature. Until
this release jrSOCtriage keyed deduplication, rate limits, rule notes and the
frequency baseline on the Wazuh rule ID, so every Suricata signature on a host
was treated as one rule, and Suricata's own severity was ignored.

**Keys and passwords can now be stored encrypted.** Until this release every
API key and password sat in config.json in plaintext. They can now live in a
credential store, encrypted with the host's systemd credential key, and they
are no longer sent to the Config page. Nothing moves on its own: you move
them when you're ready, and you can move them back.

### Fixed

- **One Suricata signature could hide another on the same host.** All
  Suricata alerts on a host shared one dedup window and one rate limit, so a
  noisy, harmless signature could hold back a different, serious one: counted,
  never triaged. Each signature now has its own dedup window, rate limit,
  first-seen check and frequency baseline.
- **Suricata severity was invisible to level filtering.** Every Suricata alert
  arrived as level 3, so at the default `min_rule_level` of 6 no Suricata alert
  ever reached the LLM, not even a severity-1 signature. Suricata's severity is
  now mapped onto the rule level (see Changed).

### Added

- **Credential store.** Each key or password can live in config.json
  (plaintext) or encrypted in `/var/lib/jrsoctriage/credstore`, one file per
  credential, using systemd's credential encryption with the host key
  (`systemd-creds`, systemd 250 or newer). config.json then holds a reference
  such as `{"credstore": "OpenAI-3f9a"}` in place of the key. jrSOCtriage
  decrypts the stored keys once at start-up, so nothing changes while it runs.
  On the Config tab:
  - **Move to store** / **Move to config.json** next to every key and
    password, and **Move all** both ways. Each move encrypts, decrypts and
    checks the result before config.json changes; a failure leaves that
    credential where it was.
  - **Enter…** sets a key or password in a separate window that sends it
    straight to the server. A stored credential is replaced in the store.
  - **Reveal…** shows a stored value in a separate window, with Show and Copy;
    it hides and closes after 30 seconds.
  - **Check for plaintext credentials** lists every credential still in
    plaintext, and any copies of config.json in the install folder that hold
    plaintext credentials (old backups).
  - Moves, Enter and Reveal ask for your authenticator code (Reveal once per
    5 minutes). Every action is logged without the value.
- **Credential commands for an SSH session** (root, interface login and
  authenticator code required): `--list-credentials`, `--show-credential`,
  `--set-credential`, `--creds-to-store` and `--creds-to-plaintext` on
  interface.py. They work while the web interface is stopped. See
  running_instructions.txt → Credential store.
- **Rules for one Suricata signature.** A rule ID can now name a single
  signature: the Wazuh rule 86601, a colon, then the signature ID, for example
  `86601:2027766`. Every rule field works per signature (note, host notes,
  dedup silence, rate limit, conditions). A signature without its own rule uses
  the `86601` rule, if there is one. The Rules tab shows the format under the
  Rule ID field.
- **New Graylog fields on Suricata alerts:** `suricata_signature_id`,
  `suricata_signature` (the signature text) and `suricata_severity`
  (Suricata's own severity: 1 = high, 2 = medium, 3 = low). All three can also
  be used in rules.json conditions. See graylog_searches.txt.

### Changed

- **Suricata severity sets the rule level:**

  | Suricata severity | Level |
  |---|---|
  | 1 | 12 |
  | 2 | 8 |
  | 3 | 5 |
  | 4 and up | unchanged (Wazuh's 3) |

  The mapped level is what `min_rule_level`, the longer timeout for level 10
  and above, rule conditions, the prompt and Graylog's `wazuh_rule_level` use.
  The prompt shows where it came from, e.g. `Level : 12 (Suricata severity 1;
  1 = high)`. Note that severity comes from the signature's class type, not its
  name: some "ET INFO" signatures are severity 1.
- **Keys and passwords are no longer sent to the Config page. Explicit
  credential entry and reveal operations use separate, non-caching windows
  protected by authenticator verification.** The Config tab shows where each
  one is stored ("stored (encrypted)", "stored
  (plaintext)", "not set") instead of the value; keys and passwords are
  changed with Enter…. Saving the Config tab never changes a stored key.
  Before this release the page received every key in plaintext each time it
  loaded. A Save from a page loaded before someone else saved is refused
  (reload and make your change again).
- **Removing an endpoint card removes its stored key** when you save.
- **The Test endpoint button uses the saved key.** For a new card: Save
  Config, use Enter key…, then Test endpoint.
- **If a stored key can't be decrypted at start-up,** jrSOCtriage still
  starts: an LLM endpoint with that key is switched off until the next
  restart (each LLM call's log line says so), and any other feature runs
  without it. The web interface shows the problem when you log in.
- **Documentation:** the Suricata section of running_instructions.txt now
  describes the per-signature handling; the Wazuh `local_rules.xml` workaround
  for Suricata is no longer needed and has been removed. Fixed:
  requirements.txt and the readme said Wazuh normalizes Suricata
  severity into rule levels — it doesn't; jrSOCtriage now does. Fixed:
  graylog_searches.txt's "level 10+" search used the GELF `level` field, which
  holds syslog severity (0–7), so it never matched; it now uses
  `wazuh_rule_level`. Fixed: the dedup-key search example was unquoted, which
  Graylog rejects with a query parsing error; dedup-key searches must be
  quoted.

### Upgrading

- Replace nine files — `enrich.py`, `gelf_shipper.py`, `rules.py`,
  `database.py`, `main.py`, `prompt_builder.py`, `interface.py`, `ingest.py`,
  `llm_caller.py` — add one new file, `credstore.py`, and restart both
  services. `credstore.py` is required: the pipeline won't start without it.
  No database or configuration change.
- **Your keys stay where they are.** After the upgrade they are still in
  config.json in plaintext; nothing is moved for you. Move them to the store
  from the Config tab (or `--creds-to-store`) when you're ready, then restart
  jrSOCtriage. New keys are saved in plaintext, so you can test one before
  moving it.
- **The credential store needs systemd 250 or newer** (`systemctl --version`).
  On an older system, keep the keys in config.json: everything else works.
- **Old copies of config.json keep their keys in plaintext.** After moving to
  the store, use Check for plaintext credentials and delete the copies you no
  longer need.
- **History per signature starts at the upgrade.** Each signature on each host
  counts as first-seen once, and Suricata baselines show "Baseline not yet
  established" until three days of new history exist. Older records age out
  with normal retention.
- **More Suricata alerts may reach the LLM** if you filter by level: severity
  1–3 signatures now have levels 12, 8 and 5. Check your `min_rule_level`.
- **Graylog:** for Suricata alerts, `wazuh_rule_level` now holds the mapped
  level (12, 8 or 5), not Wazuh's 3. Saved searches that filter Suricata by
  level 3 need updating. Quote `dedup_key` values in searches (they contain
  `|`, and for Suricata also `:`).
- rules.json is read at start-up: restart the pipeline after editing rules.
- A `force_escalate_if` on `suricata_severity` still works, but is no longer
  needed to get serious signatures past a level filter.

---

## [1.2.0] — 2026-12-19

**This is the first part of 1.2, not all of it.** 1.2 isn't finished. The
changes in this release made such a difference under load that we didn't want
to hold them back until it is. The rest of 1.2 — alert correlation, the
credential store, password change without re-enrolling two-factor
authentication, and the email test in the web interface — will follow as 1.2.x
releases.

**Why now.** Since 1.1 was released, the cloud "mini" and fast-tier LLMs have
become slower and less consistent: in our measurements, response times roughly
doubled and the slow tail grew. Keeping up with the same alert volume took far
more workers, and on the standard Python build more worker threads mean more
contention for the interpreter's global lock (the GIL). 1.1 wasn't built for
those worker counts. This release removes the bottlenecks that made large
worker pools stall, adds burst mode so the extra workers exist only when they
are needed, and lets you turn thinking off on the models where that makes them
fast again. In our 1000x load test (a 4 vCPU test VM, standard Python build) it
handled about 34 million alerts a day with 12,000 LLM triage calls an hour at
~8 s each, with no lag and no lost alerts.

### Fixed

- **Large worker pools could stall under heavy alert volume.** Three
  bottlenecks compounded when many workers ran at once; all three are fixed:
  - **A new connection for every outbound HTTP call.** LLM endpoints,
    enrichment lookups, Graylog and ntopng each opened a fresh connection — DNS
    lookup and TLS handshake included — for every request. Every HTTP client
    now reuses keep-alive connections from shared per-service pools. Pools are
    sized to the most workers that can run at once (Max Workers plus burst
    capacity), so workers never queue for a connection. The pool size is
    logged at start-up (`HTTP pools : N connection(s) per target host`).
  - **The Graylog connection pool was smaller than the worker pool**, so
    workers queued for a connection whenever more of them needed Graylog
    context at once than the pool held. It now uses the same shared pools,
    sized as above.
  - **Network enrichment ran before deduplication.** Reputation and
    threat-intel lookups (VirusTotal, OTX, AbuseIPDB, GreyNoise, KEV, EPSS,
    GeoIP, WHOIS) ran on every alert, including the ~90% that are then dropped
    as duplicates. A slow or rate-limited lookup therefore held a worker for
    alerts that were about to be discarded, and under a duplicate-heavy storm
    it could tie up most of the pool. Enrichment is now split: only what
    deduplication needs (canonical hostname, dedup key, rule id) runs before
    it; every network lookup runs after it, for surviving alerts only. Verdicts
    are unaffected — the same enrichment reaches the LLM prompt.
- **Registry change alerts were treated like file changes in VirusTotal / OTX
  results.** For a Wazuh registry-value change, the hash is of the value's
  data, not of a file, so "not in the VirusTotal corpus" is expected — but the
  prompt presented it like an unknown file, which pushed models toward NOTE on
  routine registry churn. Registry FIM alerts now label the hashes as registry
  value data and say that a miss is expected (a hit is still strong evidence).
  The lookups still run — malware that stores a payload in a registry value
  can still match. Every other alert's prompt is unchanged.
- **Anonymized host names could be left in the answer.** When a cloud model
  started a sentence with an alias ("Host-p is …"), the capitalized alias
  didn't match and the real name was not restored, so the verdict no longer
  said which host it meant. Aliases are now restored whatever their
  capitalization, and only as whole words. Nothing was ever sent to the cloud
  unanonymized; this only affected what you saw.
- **Claude 5.x models failed every call.** `temperature` is no longer sent to
  Claude 5.x models (they reject it), and replies are read from all text
  blocks, skipping thinking blocks (Claude 5.x thinks by default, and 1.1 read
  only the first block).
- **Saving the LLM settings in the web interface deleted endpoint keys the form
  doesn't show** (for example `effort`, or a custom OpenAI base URL). They are
  now kept.

### Added

- **Burst mode.** When the pipeline falls behind, burst mode adds extra workers
  for as long as LLM work is queued, and retires them shortly after the queue
  clears. Off by default (`qos.burst_mode`).
  - Starts when the oldest waiting alert has waited
    `qos.burst_max_queue_wait_s` (default: the average timeout of the
    endpoints taking normal traffic) with two or more alerts waiting.
  - Burst workers' LLM calls go to the burst targets: the fallback endpoints,
    or the cloud endpoints themselves when there is no fallback. Capacity comes
    from those endpoints' `max_concurrent`.
  - Curve off (default): straight to full capacity. Curve on:
    `qos.burst_tiers` steps.
  - Scale-down after 10 s of lower demand; a retired worker finishes the alert
    it is on.
  - HTTP 429 from a burst target removes a burst worker and pauses additions
    for 60 s (`RATE_LIMITED`).
  - Optional daily cap on burst calls (`qos.burst_daily_limit`; unlimited by
    default), persisted across restarts in `.burst_state.json` next to
    `config.json`, reset at local midnight.
  - New log lines `[BURST] …`; new Graylog field **`gl2_llm_route`**
    (`primary` | `failover` | `burst`), also shown as `route=` on each
    "responded in" log line.
- **Longer LLM timeout for high-severity alerts** (rule level 10 and above):
  `qos.high_severity_extra_timeout` (off by default) adds
  `qos.high_severity_extra_timeout_s` seconds (default 15) to every endpoint's
  timeout.
- **Round Robin with Fallback** LLM strategy (`round_robin_fallback`) and the
  per-endpoint **Round-robin fallback** flag (`rr_fallback`): rotate across
  some endpoints and keep others as a last resort.
- **QoS / Max Workers card** in the web interface for the settings above.
- **Thinking / reasoning on or off per endpoint** ("Extended thinking /
  reasoning" on each endpoint card; `thinking` in config.json):
  - Off is faster and cheaper (thinking is billed as output). What it does to
    verdicts depends on the model; our test results are in
    `running_instructions.txt` → THINKING / REASONING.
  - **Claude Haiku 5.5 and GPT-6 Luna default to Off.**
  - Claude and OpenAI models are checked against this release's
    supported-model list as you type; the Model field suggests the supported
    models and marks those tested with jrSOCtriage. Any name can still be
    typed.
  - **New model** checkbox for cloud models that aren't on the list: thinking
    is sent as you set it, and you're responsible for the model name and its
    thinking settings.
  - llama.cpp: Off sends `chat_template_kwargs {"enable_thinking": false}` —
    works on models whose chat template reads it (Qwen4's does). Ollama: Off
    sends `"think": false` (model dependent). Local endpoints are never checked
    against the list.
  - Gemini: no thinking control — no current Gemini model can turn thinking
    fully off.
  - `"effort"` (`low` … `max`): an expert setting in config.json only, for
    Claude 5.x models that support it.
  - The "responded in" log line now shows output and thinking/reasoning token
    counts (Anthropic, OpenAI) or reasoning characters (llama.cpp, Ollama); 0
    means Off took effect.
- **Test endpoint button** on each endpoint card: sends one made-up alert with
  the card's current settings, saved or not, and reports what failed
  (connection, API key, model name, rejected setting, credit or rate limit,
  timeout, response format), with the response time, token counts, and the
  request and response (API key removed).
- **Running the pipeline on free-threaded Python (3.14t)** — new guide,
  `freethreaded_python.md`. Same jrSOCtriage code; only the interpreter in the
  pipeline's unit file changes. Needed when you need more than 260 workers (Max
  Workers plus burst capacity; the limit measured on a consumer Zen 5 CPU), or when the pipeline reaches 100% of one CPU
  core on the standard build.

### Changed

- **Max Concurrent defaults by endpoint type:** 1 for local endpoints, 10 for
  cloud endpoints (before 1.2 every type defaulted to 10, which let more calls
  queue inside a single-slot local server than it could serve).
- **Model recommendations (December 2026 testing):** local — Qwen4-35B-A3B on a
  24 GB card, thinking off for speed or on for the best investigation; the
  16 GB UD-IQ2_XS quant needs thinking on. Cloud — GPT-6 Luna with reasoning
  off; Claude Haiku 5.5 with thinking off for very high volume. Gemini 3.5
  Flash-Lite and Gemini 3.8 Flash are not recommended. GPT-4o mini (the 1.1
  recommendation) and GPT-4.1 mini are no longer recommended: both have had
  days when calls take about twice as long, all day, for days on end.
- **Documentation:**
  - Worker sizing now uses the measured p95 response time plus a 30% margin
    instead of a fixed 1.40 multiplier on the mean, with a command to measure
    your own; on cloud, size resident workers for your average load and let
    burst mode carry the peaks. On the standard Python build, keep Max Workers
    plus burst capacity at or below 260 (measured on a consumer Zen 5 CPU;
    slower cores reach the limit sooner).
  - Deduplication is now described correctly: the first alert is triaged at
    once, repeats inside the window are counted into the frequency baseline
    (not attached to the triaged alert), and the window is timed from the
    first alert. The comparison with Wazuh frequency thresholds and timeout
    suppression was rewritten to match.
  - How workers, Max Concurrent and the strategy fit together; alerts can be
    processed out of order (use the Wazuh time for timelines); Suricata
    signatures share one Wazuh rule (with a workaround); new FAQ entries on
    memory use, out-of-order alerts, locked admin sessions and tracing a
    privileged logon with no source.

### Upgrading

- No configuration change is required. Burst mode and the high-severity
  timeout are off until you turn them on; new settings take their defaults.
- **Claude Haiku 5.x users:** thinking is now off by default. With thinking on
  (1.1's behaviour), Claude Haiku 5.5 marked about a third of its calls NOTE
  and 8% NOTIFY in our testing, so we don't recommend turning it back on. If
  you need the 1.1 behaviour anyway, set the endpoint's thinking to On
  (`"thinking": "adaptive"`).
- **GPT-6 Luna users:** reasoning is now off by default. To keep the 1.1
  behaviour, set the endpoint's thinking to On.
- **Local endpoints with no `max_concurrent` set** now default to 1 instead of
  10. Set it explicitly if your local server runs more than one slot.
- **If you raised Max Workers to keep up with slower cloud models:** re-check
  against the sizing guidance. On the standard Python build, idle workers add
  CPU on every alert; burst mode lets you keep the resident pool small and add
  workers only during surges.
- New files in this release: `http_session.py`, `burst.py`,
  `model_support.py`, `llm_test.py`, `freethreaded_python.md`. Update the
  whole tree (`git pull`), not individual files.

---

## [1.1.9.1] — 2026-12-10

### Changed

- **MISSING INFO commands are now bracketed and cut-and-paste ready.** Local
  models such as Qwen4-35B-A3B tended to put comments in the middle of the
  commands they suggested and to wrap commands in single quotes that are hard
  to see, so a command often could not be pasted and run as written. The
  built-in triage guidance now tells the model to put each complete command
  inside square brackets, with no single-quote wrapping and no `#` comments or
  notes inside the command, and to write any explanation outside the
  brackets. This is a prompt-text change only; no configuration change is
  needed. Restart the pipeline after updating for it to take effect.

---

## [1.1.9] — 2026-12-08

### Fixed

- **`git pull` failed on every install after the first update.** `setup.sh`
  rewrote the paths inside the tracked `jrsoctriage.service` and
  `jrsoctriage-interface.service` files, and Getting Started told operators
  to `chmod +x setup.sh`, which Git also counts as a change because the file
  was stored non-executable. As soon as a release touched any of those three
  files, `git pull` stopped with "Your local changes ... would be
  overwritten". `setup.sh` now writes path-corrected copies of the unit files
  to `systemd/` and never edits tracked files, and `setup.sh` is stored as
  executable. A `.gitignore` covers `systemd/`, the venv and every
  per-install working file, including the ones that hold credentials.

- **`setup.sh` failed its import check on hosts without the interface's
  packages in system Python.** The check resolved every module's imports with
  system Python, including `interface.py`, whose Flask, bcrypt, pyotp and
  qrcode live only in the venv. On a minimal host this reported "MISSING
  interface.py needs bcrypt" and stopped setup. `interface.py` is now checked
  with the venv's Python, the one its service runs.

### Changed

- **`setup.sh` creates the first web-interface admin user.** On a fresh
  install run from a terminal, it runs the username, password and TOTP
  prompts itself, then prints the remaining steps last so they stay on
  screen: install and enable the units from `systemd/`, start the interface,
  configure, and start the pipeline from the Restart tab. Previously the
  operator had to start the interface by hand for first-run setup, and its
  QR code pushed the systemd instructions off the screen. Without a terminal,
  `setup.sh` prints the command to run instead.

- **New `interface.py --init-auth`.** Creates the first admin user and exits
  without starting the web server; does nothing if a user already exists.

- **On updates, `setup.sh` reports unit-file differences instead of
  overwriting.** It compares `systemd/` with the installed copies in
  `/etc/systemd/system`, prints a `diff` command for any that differ, and
  ends with the restart command. Local edits such as `--port` belong in the
  installed copies, which it never touches.

- Getting Started Sections 3, 12 and 13, the running instructions' systemd
  section and the interface guide describe the new flow.

### Upgrading from 1.1.8 or earlier

Older `setup.sh` runs left edited unit files behind, so the first pull of
this version stops with the "local changes" error. Discard them once:

```
git checkout -- jrsoctriage.service jrsoctriage-interface.service setup.sh
git pull
sudo bash setup.sh
```

Your installed services keep running throughout; nothing in
`/etc/systemd/system` changes.

---

## [1.1.8] — 2026-12-08

Documentation and packaging defaults only. No code changes.

### Changed

- **Default install location is now `/opt/jrsoctriage`.** The file paths in
  `config.json.sample` (hosts, rules, roles, database, log, position file)
  have always pointed at `/opt/jrsoctriage`, but Getting Started and the two
  systemd unit files recommended `/mnt/appdata/jrsoctriage`. An install that
  followed the guide got unit files that `setup.sh` corrected, but a config
  whose file paths pointed somewhere else. The guide, the unit-file defaults,
  the `setup.sh` comment and the running instructions now all use
  `/opt/jrsoctriage`. Installing anywhere else still works: `setup.sh`
  rewrites the unit files, and the file paths are on the **Paths** card of
  the Config tab.

- **Recommended local model is now Qwen4-35B-A3B on llama.cpp.** README,
  running instructions and Getting Started describe the UD-Q3_K_XL quant on
  24GB cards and UD-IQ2_XS on fast 16GB cards (RTX 5080 tested), with a
  45-second endpoint timeout, the exact `llama-server` launch commands, and
  25 hours of round-robin results from both cards. gemma4:26b remains a
  validated alternative. GPT-6 Luna is added as a validated cloud model.
  GPU prices were removed from the documentation; cost is now worked out
  from the operator's own call volume.

### Fixed

- **Getting Started told operators to verify Graylog shipping with
  `application:jrsoctriage`.** jrSOCtriage ships no `application` field, so
  that search always returns nothing, even when shipping works. The guide
  now uses `_exists_:jrsoc_org`, which every shipped record carries (as `N/A`
  when the Deployment card is blank). Getting Started also gains an optional
  step for the Deployment card, for installs that share one Graylog.

Existing installs need no change.

---

## [1.1.7] — 2026-12-05

### Security

- **Anonymization missed values that follow an escape sequence in the alert
  JSON.** The prompt includes the alert as JSON text, where a tab is written
  as the two characters `\t`. The substitution and IP-discovery patterns
  required a word boundary before each value, and `\tDC01` has none: `t` and
  `D` are both word characters. Windows event messages put a tab before
  nearly every value, so account names, workstation names, domain names and
  source network addresses inside the `message` field were sent to cloud
  endpoints unanonymized. The same values in the structured event fields were
  replaced correctly, which is why the leak was easy to miss.

  **This affected every previous version** for any cloud endpoint with
  anonymization enabled. Local endpoints never anonymize and are not affected.
  If you send alerts to a cloud endpoint, assume that values in Windows event
  messages reached that provider.

  Values are now also recognized directly after `\t`, `\n`, `\r`, `\f`, `\b`
  and `\uXXXX`. This only adds match positions: everything matched before is
  still matched, and the trailing boundary is unchanged, so the IP-prefix guard
  (`52.107.246.2` versus `52.107.246.213`) still holds.

  A visible side effect was the model reporting a mismatch between an event's
  message and its decoded fields, for example `DC01$` versus `dc01$`. The
  model was seeing the real name in one place and an alias in the other.

### Changed

- The IPv4 and IPv6 discovery patterns are compiled once at import rather
  than on every anonymized prompt.

No configuration change is required.

---

## [1.1.6] — 2026-12-04

### Fixed

- **Newer OpenAI models were sent the legacy request parameters.** The OpenAI
  endpoint chooses the request shape by model name. Only `gpt-5`, `o1`, and
  `o3` were recognized as using `max_completion_tokens`. Every other model,
  including the `gpt-6` family (Luna, Sol, Astra) and `o4`, was sent
  `max_tokens` and an explicit `temperature`. OpenAI's reasoning models reject
  those parameters, so a cloud endpoint configured with one of these models
  failed on every call. When it was the only remaining endpoint, alerts were
  recorded as `VERDICT: FAILED`.

  The `gpt-6` and `o4` prefixes are now recognized. Older chat models such as
  `gpt-4o-mini` and `gpt-4.1-mini` keep the legacy parameters, unchanged.

  On models that use `max_completion_tokens`, reasoning tokens count against
  the same 4096-token cap as the visible verdict. The comment that said
  otherwise has been corrected.

  No configuration change is required.

---

## [1.1.5] — 2026-07-20

### Fixed

- **`setup.sh` installed the pipeline's dependencies for the wrong user.** The
  pipeline service runs as root (`User=root`), so `requests` and `dnspython`
  must be present in root's system Python. `setup.sh` installed them as
  whoever invoked the script, and its own import check verified against that
  same user — so an install run without root would report success while the
  root service still failed to start on a missing `requests` or `dnspython`.

  `setup.sh` now requires root and exits early with instructions if run
  without it. Dependencies install into root's system Python, and the import
  checks run as root, verifying what the service will actually see. The
  documentation already instructed `sudo ./setup.sh`; the script now enforces
  it.

---

## [1.1.4] — 2026-07-20

### Fixed

- **`setup.sh` reported success after a failed self-test.** The completeness
  check printed its warnings and the script then printed "Setup complete!" and
  exited `0`, so a scripted install or a CI step would treat a broken install
  as good. A failed check now prints a clear failure banner and exits `1`.
  Everything before the check has already been done at that point, so it
  remains safe to fix the problem and re-run.

- **`setup.sh` did not verify the state-file templates it depends on.** A
  missing template produced the misleading line "nothing to initialize —
  working files already present" and an install with no configuration at all.
  Templates are now checked up front, and a missing one is fatal only when the
  corresponding working file is also absent — so re-running after an install
  still succeeds if the templates have since been removed.

  Missing unit files are reported as a warning rather than an error, since an
  operator who has already installed them under `/etc/systemd/system` may
  legitimately have removed the local copies.

- **The `PYTHON_BIN` override did not reach the generated unit file.**
  `PYTHON_BIN=python3.14 bash setup.sh` installed dependencies and ran its
  checks with that interpreter, but always wrote
  `ExecStart=/usr/bin/python3 main.py` into `jrsoctriage.service` — so the
  service could run an interpreter that was never prepared or tested. The
  override is now resolved to an absolute path and used consistently for
  installation, verification, and the unit file.

- The import check now also covers `maintenance`, `merge_hosts`, and
  `wazuh_import`, which were omitted.

- `running_instructions.txt` referred to `config_json.sample`; the shipped
  template is `config.json.sample`.

---

## [1.1.3] — 2026-07-20

### Fixed

- **A clean install could not reach first run by following the documented
  steps.** Three separate defects in the install path, all present since
  1.0.0:

  - **`setup.sh` did not install the pipeline's dependencies.** It set up the
    interface venv only. The getting-started guide states that `requests` and
    `dnspython` are installed system-wide in the same run; they were not, so
    the pipeline could fail on import depending on what the host already had.
    `setup.sh` now installs `requirements.txt` against system Python, falling
    back to `--break-system-packages` on distributions that mark system Python
    as externally managed, and prints manual instructions if both fail.

  - **No state file was ever initialized from its template.** `setup.sh`
    looked for `config.json.sample`, `hosts.json.sample` and so on, while the
    distribution shipped `config_json_sample.txt`, `hosts_json.sample` and
    other inconsistent spellings. Nothing matched, so a fresh install had no
    `config.json` to start from. `roles` was also missing from the list
    entirely. The templates are now named consistently as
    `<name>.json.sample`, `roles` is included, and `setup.sh` still accepts
    the older spellings so an upgrade in place works.

  - **`jrsoctriage.service` understated the pipeline's dependencies**, naming
    only `requests`. `dnspython` is equally required — reverse DNS is on the
    enrichment path. Corrected, with both distro and pip instructions.

- **`setup.sh` now verifies the distribution before doing any work**, listing
  every runtime module and failing with the specific missing filenames rather
  than proceeding to a broken install.

### Added

- **`setup.sh` finishes with a completeness check.** It resolves the local
  import graph statically, then imports every pipeline module with system
  Python and the interface with the venv Python.

  The static pass matters because `main.py` imports its sibling modules inside
  functions rather than at module level, so a plain `import main` succeeds even
  when modules are missing — which is how the missing `lag_logger` in 1.1.1
  escaped notice. Walking the syntax tree finds deferred imports that importing
  the module cannot.

---

## [1.1.2] — 2026-07-20

### Fixed

- **The service could not start from a clean install.** `main.py` imports
  `lag_logger` unconditionally during startup, but the module was not included
  in the distribution, so the pipeline raised `ModuleNotFoundError: lag_logger`
  the moment the service was started.

  **This affected 1.0.0, 1.1.0, and 1.1.1.** It is distinct from the 1.1.1 fix
  and was not covered by it: the 1.1.1 issue failed at *module import*, while
  this one failed later, at *service start*, so a successful `import main` did
  not reveal it.

  `lag_logger.py` is now part of the distribution, where it belongs. It is
  product code rather than tooling: it provides the `NullLagState` object used
  on the default path when observability is disabled, and it implements the
  `[LAG]` diagnostic line documented in the configuration reference and the
  FAQ, controlled by `observability.lag_log_interval_seconds`.

  No configuration change is required. `[LAG]` output remains off by default.

---

## [1.1.1] — 2026-07-20

### Fixed

- **The pipeline could not start from a clean install.** `enrich.py`,
  `graylog_fetch.py`, and `ntopng_fetch.py` imported `perf_diag`, an internal
  diagnostic counter module that is deliberately not part of the distribution.
  A fresh clone therefore failed at import with
  `ModuleNotFoundError: perf_diag` before the service could start.

  **This affected 1.0.0 and 1.1.0.** It was invisible in development because
  the module is present there.

  The import is now guarded and falls back to a no-op stub covering the full
  call surface, so the absence of the diagnostic module can never stop the
  pipeline. Behavior is unchanged where the module is present.

  `perf_diag` remains excluded from the distribution deliberately: it takes a
  lock on the per-alert path when enabled, which is exactly the class of
  worker-serialization point removed during the concurrency hardening work.
  The instrumentation call sites stay in place as permanent hooks — dropping
  the module into an install enables them, and its absence disables them.

  No configuration change is required, and no configuration key is affected.

---

## [1.1.0] — 2026-07-19

### Added

- **Five per-indicator threat-intelligence sources**, each with its own config
  card, prompt section with interpretation guidance for the LLM, and flat
  Graylog fields for searching (see `graylog_searches.txt`, "Threat
  Intelligence Searches"). Every source supports the vendor's free tier and
  commercial tier through the same integration; per-source rate-limit
  warnings are off by default and can be enabled per card.
  - **GreyNoise** — is the source IP scanning the whole internet, or just
    you. `not_seen` (not mass-scanning) is the targeted-activity signal.
    Ships `gl2_greynoise_class`.
  - **CISA KEV** — is the alert's CVE confirmed actively exploited in the
    wild. Catalog cached locally (24h refresh, non-blocking, stale-serve
    with visible annotations when the CISA feed is unreachable). Ships
    `gl2_kev_listed`.
  - **EPSS** — modeled probability the CVE will be exploited in the next
    30 days; renders beside KEV so confirmed-past and likely-future
    exploitation are read together. Ships `gl2_epss_max`.
  - **VirusTotal** — antivirus engine detections for file hashes (FIM
    alerts) and external IPs, with a per-alert lookup cap for free-tier
    quota protection (over-cap hashes annotate `NOT_CHECKED`, never
    silently skipped). Ships `gl2_vt_malicious`.
  - **AlienVault OTX** — community threat reports (pulses) referencing the
    alert's hashes or external IPs. Works keyless at a lower rate ceiling;
    pulse names are unvetted community labels and the prompt says so.
    Ships `gl2_otx_pulses`.
- **Mentioned-IP intel fields.** External IPs that appear in an alert's
  raw log text (as opposed to the alert's structured source/destination
  parties) now ship their own worst-of Graylog fields:
  `gl2_mentioned_greynoise_worst` and `gl2_mentioned_abuse_max`. The
  party fields (`gl2_greynoise_class`, `gl2_abuse_score`) stay
  party-only by design — a domain controller alert whose log happens to
  contain a resolved malicious IP never ships a malicious class on the
  party fields, but the mention is now searchable in its own right.
  On hash-bearing alerts (and only those), VirusTotal and OTX also run
  on mentioned external IPs — IP reputation corroborating hash intel on
  the same record — rendering on the mentioned line and shipping
  `gl2_mentioned_vt_malicious` / `gl2_mentioned_otx_pulses`; hash-less
  alerts spend no VT/OTX quota on mentioned IPs.
- **Config tab split into two sub-tabs** — "Source & Enrich" and
  "Processing, LLM & Etc." — replacing the single thirteen-card panel.
  Sub-tab choice is deliberately not remembered between visits; settings in
  both sub-tabs save together exactly as before.

### Changed

- **AbuseIPDB rate-limit handling now fails loud.** A 429 during normal
  operation logs an operator WARNING naming the unchecked IP, annotates the
  record `RATE_LIMITED` instead of a silent `N/A`, and never caches the
  degraded result — the next alert re-asks as soon as quota recovers.
  Rationale: hitting a free-tier rate limit mid-operation often *is* the
  attack signal (elevated external-IP volume); silently skipping reputation
  lookups at that exact moment is the wrong behavior. All v1.1 sources
  inherit this contract.

- **The startup `[DIAG]` watchdog line prints only when the stall
  watchdog is actually enabled.** The watchdog is dormant, disabled by
  default, and undocumented; a startup log advertising
  `watchdog_enabled=False` for a subsystem no operator can find in any
  doc invited the wrong curiosity. Enabling it (an undocumented
  diagnostics setting) restores the line.

### Fixed

- **ntopng interface ID of `0` could not be set or kept through the web interface.**
  A falsy-zero bug in the interface meant a saved `ifid: 0` was displayed as `1`,
  and saving *any* ntopng setting afterwards wrote `1` back to the config —
  silently breaking ntopng enrichment. `0` is a perfectly ordinary id — ntopng
  assigns ids by an interface's position in its own interface list, so the value
  you get depends entirely on your ntopng configuration.

  **If you use ntopng enrichment:** check `config.sources.ntopng.ifid` against the
  id shown in ntopng's interfaces list. If a previous save rewrote it, set it back
  and restart the service. Note that ntopng interface ids are **not stable**: they
  are positional, so an ntopng upgrade, a config change, or a state reset can renumber
  your interface. Re-check the id after any ntopng maintenance.

- Default ntopng `ifid` is now `0` (was `1`). Neither value is universally correct —
  the id depends on your ntopng interface list — but `1` was an arbitrary guess that
  the interface then made impossible to override with `0`.
- The ifid field's hint no longer claims the value is "usually 1 or 2". It now explains
  that the id is positional, points the operator at ntopng's interfaces list, and warns
  that the id can change after ntopng maintenance.
- **Two settings fields rejected server-valid values.** `min_baseline_days`
  and `first_seen_lookback_days` were bounded 1–30 and 1–90 in the web
  interface while the server accepts 0–365 for both. `0` is meaningful —
  for `min_baseline_days` it means "no baseline history required". The
  interface now permits the full server-declared range.
- **Six more settings fields could not hold a saved `0`** — the same
  falsy-zero bug class as the ntopng ifid fix above: a saved `0`
  displayed as the field's default, and any subsequent save wrote the
  default back. Affected: Graylog source context window and max results,
  Graylog output port, and per-endpoint priority, timeout, and max
  concurrent. Check these fields against your `config.json` if you ever
  set one to `0` and found it reverted.

### Removed

- **Dead "include full JSON" toggle removed from the Config tab.** It was
  wired to nothing — the pipeline never read it. If your `config.json`
  still contains an `include_full_json` key, it is inert and can be
  deleted or ignored.

---

## [1.0.0] — 2026-07-02

Initial public release.

- Wazuh alert ingestion, including Wazuh-ingested Suricata detections.
- Heterogeneous context enrichment: Graylog logs, Zeek flows, ntopng L7 active flows,
  and per-indicator intelligence (AbuseIPDB reputation, WHOIS, reverse DNS, GeoIP).
- Deterministic pre-LLM rules for escalation, suppression, and routing.
- Deduplication with aggregated database writes.
- LLM triage against local or cloud inference endpoints, with automatic failover and
  prompt anonymization for cloud endpoints.
- GELF shipping to Graylog and email notification for escalated verdicts.
- Web interface for configuration, host and role context, rules, and diagnostics.
