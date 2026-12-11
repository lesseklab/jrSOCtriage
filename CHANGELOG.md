# Changelog

All notable changes to jrSOCtriage are documented here.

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
