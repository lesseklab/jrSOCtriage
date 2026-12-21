# Getting Started with jrSOCtriage

This guide walks through a fresh installation of jrSOCtriage from "I just downloaded the code" to "alerts are being triaged and shipped to Graylog." Each section explains what is being set up and why, then gives the concrete steps.

The guide assumes a moderate level of technical comfort: you know your way around a Linux shell, you can run `sudo` commands, and you have administrative access to the systems jrSOCtriage will integrate with. Detailed explanations are included where they help — experienced operators may skip ahead.

If you want the full reference for any setting touched on here, see `running_instructions.txt` for the config schema and `interface_guide.txt` for the web interface.

---

## Section 1: Prerequisites

### What we are checking, and why

jrSOCtriage sits on top of your existing security stack. It does not replace your SIEM, IDS, or log collector; it reads alerts from them and decides which ones deserve attention. It uses an LLM to decide. Before you start, the upstream pieces need to exist and produce alerts.

Confirm the following are running and reachable from the host where jrSOCtriage will live:

- **Wazuh manager** — required. jrSOCtriage reads `alerts.json` from the Wazuh manager. jrSOCtriage reads only alerts written to alerts.json. Logs that do not trigger Wazuh rules will not enter the pipeline. For system logs jrSOCtriage uses graylog.  At a high level, the pipeline is: Wazuh → jrSOCtriage → Graylog, with optional context from Graylog, Zeek, and ntopng. If your Wazuh runs on a different host, you will need shared storage or a sync mechanism to make that file readable from the jrSOCtriage host.
- **Graylog server** — required. Used for both context logs (input) and verdict logging (output). JrSOCtriage without Graylog works, but jrSOCtriage without Graylog produces no audit trail for SUPPRESS verdicts and very limited operational visibility.
- **Linux host with Python 3.13 or 3.14** — required. The jrSOCtriage host. Tested on Ubuntu 25.10 and 26.04 LTS. The `whois` command-line tool must be installed (`sudo apt install whois` or `sudo dnf install whois`) — jrSOCtriage shells out to it for external IP enrichment. If `whois` is not available, those enrichments are silently skipped and the operator may not realize why org/netname fields are blank.
- **An LLM endpoint** — required. Either a local LLM server OR a paid API key for one of the supported cloud LLMs (Anthropic Claude, OpenAI GPT, Google Gemini). The reference local configuration is **Qwen4-35B-A3B on llama.cpp**: the UD-Q3_K_XL quant on a 24GB GPU (RTX 3090 / 4090 / 5090), or the UD-IQ2_XS quant on a *fast* 16GB GPU (RTX 5080 tested; RTX 5070 Ti, 4080 Super and 4080 expected to work but untested). Slow 16GB cards (e.g. RTX 5060 Ti 16GB) and smaller models are not recommended. The LLM host also needs about 11 GB of free system RAM for this model. gemma4:26b on Ollama or llama.cpp with a 24GB GPU is the validated alternative — lower triage quality, but reliable. For cloud, GPT-6 Luna with reasoning off is the 1.2 recommendation. See `running_instructions.txt` → MODEL SELECTION for what we recommend in which situation and for the exact launch commands.
- **Outbound network access** if using cloud LLMs and AbuseIPDB enrichment.

Optional but recommended infrastructure:

- **Zeek** — running on a SPAN/mirror port. Provides network flow context (DNS queries, connection records) that significantly improves LLM verdict quality.
- **ntopng** — running on the same SPAN port as Zeek. Provides L7 protocol context (TLS.Azure, HTTP.Google, etc.) for active flows.
- **SMTP server or relay** — if you want email notifications for NOTIFY-grade alerts.

If any of the required pieces above are not yet running, install them first using their vendor documentation. jrSOCtriage cannot configure them.

---

## Section 2: Getting the Code

### What we are doing, and why

jrSOCtriage ships as a directory of Python files plus configuration schemas and helper scripts. There is no compiled binary and no package manager entry. You drop the directory onto your host, run a setup script, and you are ready to configure.

### Steps

1. Choose an install location on the jrSOCtriage host. The recommended location is `/opt/jrsoctriage`, which is where the file paths in `config.json.sample` and the provided systemd unit files point. Any path works: if you choose a different one, `setup.sh` updates the unit files automatically, and you change the file paths on the **Paths** card of the Config tab to match.

2. Clone or download the jrSOCtriage source into that directory:

   ```bash
   sudo mkdir -p /opt/jrsoctriage
   sudo chown $USER:$USER /opt/jrsoctriage
   cd /opt/jrsoctriage
   git clone <repository-url> .
   ```

   If you received the source as a tarball, extract it instead:

   ```bash
   tar -xzf jrsoctriage-1.0.tar.gz -C /opt/jrsoctriage --strip-components=1
   cd /opt/jrsoctriage
   ```

3. Verify the directory contains `setup.sh`, `interface.py`, `main.py`, `requirements.txt`, `interface_requirements.txt`, and the two `.service` files:

   ```bash
   ls
   ```

   You should see those files plus the various Python modules. If anything is missing, the next steps will fail.

---

## Section 3: First-Time Setup

### What we are doing, and why

The pipeline (`main.py`) needs two third-party Python packages: `requests` (HTTP client) and `dnspython` (thread-safe reverse DNS lookups). Both get installed system-wide so the systemd service can find them when running as root. The web interface (`interface.py`) needs Flask, bcrypt, pyotp, and qrcode — these get installed into a Python virtual environment so they do not pollute your system Python. `setup.sh` handles all of this in one run.

`setup.sh` also writes systemd unit files for your install directory into a `systemd/` folder, locks down permissions on your config files, and — on a fresh install — walks you through creating the first web-interface admin user. It finishes by printing the exact next steps, so they are the last thing on your screen.

### Steps

1. From the install directory, run setup:

   ```bash
   sudo ./setup.sh
   ```

   `setup.sh` is executable in the repository. If your copy came from an archive that dropped the executable bit, run `sudo bash setup.sh` instead. The script prints progress as it works; if anything fails, the error message tells you what is wrong. Re-running it is safe — it skips work that is already done.

2. Near the end, `setup.sh` creates the first admin user for the web interface. It prompts you in the terminal:
   - For a username (case-sensitive — pick one and remember its capitalization)
   - For a password (minimum 8 characters, must include both uppercase and lowercase letters)
   - To scan a TOTP QR code printed in the terminal with an authenticator app (Google Authenticator, Authy, 1Password, Bitwarden, etc.)
   - To verify the TOTP by entering a current code

   If `setup.sh` is not run from an interactive terminal, it skips this and tells you to run `sudo ./venv/bin/python3 interface.py --init-auth` instead, which does the same thing.

3. Install and enable the two services, then start the web interface. These are the commands `setup.sh` prints at the end:

   ```bash
   sudo cp systemd/jrsoctriage.service systemd/jrsoctriage-interface.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable jrsoctriage-interface jrsoctriage
   sudo systemctl start jrsoctriage-interface
   ```

   Copy the files from `systemd/`, not the `.service` files in the install directory itself — those are templates, and only the copies in `systemd/` carry your install path. Do not start the pipeline (`jrsoctriage`) yet; you will start it from the interface once it is configured (Section 12).

4. Open the interface. On the jrSOCtriage host itself, browse to `http://127.0.0.1:9090`. From another machine, open an SSH tunnel first, then browse to the same address:

   ```bash
   ssh -L 9090:127.0.0.1:9090 youruser@your-jrsoctriage-host
   ```

   The interface binds to localhost only (it is not network-accessible directly), so the tunnel is required from any other machine. If port 9090 is already in use on the host, add `--port <number>` to the end of the `ExecStart` line in `/etc/systemd/system/jrsoctriage-interface.service`, then run `sudo systemctl daemon-reload` and `sudo systemctl restart jrsoctriage-interface`.

5. Log in with the username, password, and TOTP code you just created. Sections 4 through 11 are all done in this interface.

---

## Section 4: Configure Wazuh as the Alert Source

### What we are doing, and why

jrSOCtriage's primary input is the Wazuh `alerts.json` file. Wazuh writes one JSON object per line as it generates alerts, and jrSOCtriage tails this file. Without this configured, no alerts flow into the pipeline.

### Steps

1. On the Wazuh manager, locate the `alerts.json` file. The standard location is `/var/ossec/logs/alerts/alerts.json`. Verify it exists and is being written:

   ```bash
   sudo tail -f /var/ossec/logs/alerts/alerts.json
   ```

   You should see new alerts appear as Wazuh agents report events. If nothing appears, your Wazuh deployment is not generating alerts and that needs to be addressed before continuing.

2. If the jrSOCtriage host is the same as the Wazuh manager, you can skip the next sub-step. Otherwise, make `alerts.json` readable from the jrSOCtriage host. The simplest approach is an NFS mount or rsync. The path must be readable from the jrSOCtriage host exactly as configured. If jrSOCtriage runs on a different system, ensure the file is mounted and accessible at the same path used in the configuration. The path it appears as on the jrSOCtriage host is what you will configure below.

3. In the web interface, on the **Config** tab, in the **Sources** card, in the **Wazuh** section:
   - Confirm the **Enabled** toggle is on (it should be by default).
   - In the **Alerts File** field, enter the absolute path to `alerts.json` as it appears on the jrSOCtriage host. For an on-host install: `/var/ossec/logs/alerts/alerts.json`. For a remote-mounted Wazuh: whatever path you mounted it to.

4. Scroll to the bottom of the Config tab and click **Save Config**. You should see a green confirmation. If you see an error, the path is wrong or the file is not readable by root.

5. Navigate to the **Restart** tab and restart the service. The pipeline must be restarted for new source settings to take effect.

---

## Section 5: Configure Host Inventory

### What we are doing, and why

Host inventory (`hosts.json`) tells the LLM what each host on your network is for: its role (DC, web server, workstation), its operating system, its VLAN, and any operator-supplied notes about expected behavior. Without this context, the LLM gets generic prompts and cannot distinguish "Windows Update on a workstation" from "unexpected outbound traffic from a print server."

The interface manages this through the Hosts tab. You can also edit `hosts.json` directly, but the GUI is faster for normal operations.

### Steps

1. In the web interface, click the **Hosts** tab.

2. For each host on your network you want jrSOCtriage to know about, click **Add Host** and fill in:
   - **Name**: a short identifier (e.g., `Domain_Controller`, `web01`, `analyst-laptop`). Used in alerts and in the LLM prompt.
   - **Role**: a short description of what the host does (`Domain Controller`, `Web Server`, `User Workstation`, `Print Server`).
   - **OS**: operating system family (`Windows Server 2022`, `Ubuntu 24.04`, `Fedora 41`).
   - **VLAN**: the VLAN ID this host lives on. Used for context in alerts.
   - **IP**: the host's primary IP address. The pipeline uses this for canonical hostname resolution when alerts come in by IP.
   - **Tags**: optional list of tags for grouping (`production`, `dev`, `dmz`). Free-form.
   - **Notes**: free-form description of expected behavior. This is the most important field for triage quality. Examples:
     - "Hosts the company website. Expected to receive HTTP traffic from anywhere on the internet."
     - "Domain controller. Should only accept connections from internal networks (10.0.0.0/8)."
     - "Backup server. Runs nightly rsync at 2am UTC. High network volume during that window is normal."

3. Also under the Hosts tab is a **Networks** section. Add network ranges you want jrSOCtriage to recognize as internal:
   - **Name**: a short identifier (e.g., `client_vlan`, `dmz`, `mgmt`).
   - **CIDR**: the network range (e.g., `192.168.10.0/24`, `10.0.0.0/8`).
   - **Notes**: optional description.

4. Click **Save Hosts** at the bottom of the tab. Changes to `hosts.json` are picked up dynamically by the running pipeline — no restart needed.

The more accurate this inventory is, the better the LLM's verdicts will be. You can come back and add or refine entries at any time.

---

## Section 6: Configure the LLM Endpoint

### What we are doing, and why

jrSOCtriage uses an LLM to decide whether each alert is NOTIFY-worthy, NOTE-worthy, or SUPPRESS-able. Without an LLM endpoint configured, the pipeline cannot triage anything — it would dedup and pass alerts through but not assign verdicts.

You can configure one or more endpoints. Multiple endpoints chain together as a failover sequence or a round robin. In fallback, every call goes to the first endpoint, and the next is tried only when a call to the first fails. In round robin, calls alternate evenly between the endpoints, and a call that fails is retried on the others. Round Robin with Fallback (1.2) rotates across some endpoints and keeps others as a last resort. How many calls run at once is set by Max Workers on the QoS / Max Workers card; each endpoint's Max Concurrent is only a cap on calls to that endpoint. The recommended starting configuration is one local llama.cpp endpoint running Qwen4-35B-A3B and one cloud endpoint as backup.

Before you start, the local LLM server should already be running. The exact `llama-server` launch commands for a 24GB card (Linux, systemd) and a 16GB card (Windows) are in `running_instructions.txt` → MODEL SELECTION. On a Windows LLM host, set NVIDIA Control Panel → Manage 3D Settings → CUDA – Sysmem Fallback Policy to "Prefer No Sysmem Fallback" first; otherwise a model that doesn't quite fit in VRAM loads anyway and runs about ten times slower.

### Steps

1. In the web interface, on the **Config** tab, in the **LLM** card, click **Add Endpoint**.

2. For a local llama.cpp endpoint (recommended):
   - In the **Type** dropdown, select `llamacpp`.
   - In the **Endpoint** field, enter the URL of your llama-server (e.g., `http://192.168.30.30:8080`).
   - In the **Model** field, enter a label for your logs, such as `Qwen4-35B-A3B-UD-Q3_K_XL`. llama-server answers with whatever model it was started with; this field does not choose the model.
   - Leave **API Key** empty.
   - In the **Timeout** field, enter `45`. Most calls finish in under 15 seconds, but genuinely hard alerts (new administrator accounts, SAM registry changes, domain-controller logons) can take 30-45 seconds, and those are the verdicts you least want to lose.
   - In the **Max Concurrent** field, enter `1`, to match llama-server's `--parallel 1`.
   - **Extended thinking / reasoning:** Off is about twice as fast with Qwen4 on a 24GB card and sorts alerts defensibly; On gives the most useful investigation commands. On a 16GB card running the UD-IQ2_XS quant, leave it **On** — the 2-bit quant needs thinking. (See `running_instructions.txt` → THINKING / REASONING.)

   If you have two local GPUs, add one endpoint per llama-server, each with its own name and URL, so you can see which card answered each alert.

   For a local Ollama endpoint (gemma4:26b, the validated alternative):
   - In the **Type** dropdown, select `ollama`.
   - In the **Endpoint** field, enter the URL of your Ollama server (e.g., `http://192.168.30.30:11434`).
   - In the **Model** field, enter the model name (e.g., `gemma4:26b`).
   - Leave **API Key** empty.
   - In the **Timeout** field, enter `30` (the reference value for gemma4:26b on a 24GB GPU).
   - In the **Max Concurrent** field, enter `1`.

3. To add a cloud failover endpoint, click **Add Endpoint** again. For cloud types the card has an **API Key** field instead of a URL — the provider's address is built in. Fill in the card, click **Save Config**, then click **Enter key…** on the card and paste the key into the window that opens. The key goes straight to the server; the page only shows "stored (plaintext)".
   - For OpenAI (recommended): Type `openai`, Model `gpt-6-luna`, then **Enter key…** with your OpenAI key, **Timeout** 35 seconds (with reasoning off, no call has reached that in our testing). Leave **Extended thinking / reasoning** at its default — Off for Luna.
   - For Anthropic: Type `anthropic`, Model `claude-haiku-5-5`, then **Enter key…** with your Anthropic key. Thinking is Off by default for Haiku 5.5 — leave it Off: with thinking on it marked about a third of its calls NOTE.
   - Gemini works, but in our 1.2 quality checks Gemini 3.8 Flash was only usable in a pinch, if you have no other choice, and Gemini 3.5 Flash-Lite failed — see `running_instructions.txt` → MODEL SELECTION.

   **GPT-6 Luna with reasoning off** is the 1.2 recommendation for the cloud endpoint: about 1.8 seconds per call at the median and the best investigation commands of the cloud models we tested (second only to local Qwen4 with thinking on). **Claude Haiku 5.5 with thinking off** has a tighter slow tail and suits very high volume, with weaker investigation. GPT-4o mini, the 1.1 recommendation, is no longer recommended: its speed is no longer consistent from day to day, and its investigation commands are not good. Enable anonymization for any cloud endpoint (Section 11).

   Click **Test endpoint** on each card to check it: it sends one made-up alert with the card's settings and its saved key and tells you what failed, if anything (connection, API key, model name, a rejected setting, credit, timeout, response format), along with the response time and how many thinking tokens were used (0 means thinking is off). Cloud tests are one billed call; it asks for your authenticator code.

   Once the keys work, you can move them into the encrypted credential store: **Move all to credential store** on the Config tab, then restart jrSOCtriage. See `running_instructions.txt` → Credential store.

4. Order matters.  Within the config tab, on the LLM endpoints card, set the priority for each endpoint to set the order for fail-over or round robin.   

5. In the **Strategy** dropdown, choose **Fallback** for one local endpoint with a cloud endpoint behind it: the local model handles everything and the cloud model only sees calls the local one couldn't finish. If you have two local GPUs, choose **Round Robin with Fallback**, tick **Round-robin fallback** on the cloud endpoint's card, and the two GPUs alternate calls while the cloud endpoint is used only when both fail.

   Optional (1.2): on the **QoS / Max Workers** card, set Max Workers to a few (2–4) and turn on **Burst mode** to let the cloud endpoint take the overflow when alerts back up behind a slow local call. Leave it off to start if you'd rather see your normal load first. See `running_instructions.txt` → QUALITY OF SERVICE.

6. Click **Save Config** at the bottom of the tab.

7. Navigate to the **Restart** tab and restart the service. The pipeline must be restarted for new LLM endpoint settings to take effect. 

The LLM endpoint will be exercised for real when the pipeline processes its first alert in Section 12; **Test endpoint** (step 3) checks each endpoint before that. If no context logs appear during triage, verify Graylog connectivity and credentials.

---

## Section 7: Configure Graylog (Input — Context Logs)

### What we are doing, and why

When an alert fires, jrSOCtriage queries Graylog for log entries from the affected host within a configurable time window before and after the alert timestamp. These logs go into the LLM prompt as context. Without this, the LLM has only the Wazuh alert itself — no surrounding system events, no application logs, no correlated activity.

This is the INPUT side of Graylog. The OUTPUT side (where verdicts go) is configured in Section 8.

### Steps

1. In Graylog, create or identify an API user with read access to the streams jrSOCtriage will query. The default `admin` account works for testing; for production, create a dedicated read-only user.

2. In the web interface, on the **Config** tab, in the **Sources** card, in the **Graylog** section (the one labeled "context logs"):
   - Toggle **Enabled** on.
   - In the **Endpoint** field, type the full URL of your Graylog API (e.g., `http://graylog.lab.local:9000`).
   - In the **Verify SSL** toggle, enable if Graylog uses a valid TLS certificate; disable for self-signed or HTTP.
   - In the **Context Window (minutes)** field, leave the default (`0.5` — 30 seconds before and after the alert). Increase if your environment has slow log ingestion or the default window misses relevant context.
   - In the **Max Results** field, leave the default (`100`). This caps how many log lines per alert are pulled into context.
   - In the **Username** field, enter the API user's username.
   - In the **Password** field, enter the API user's password.

3. Click **Save Config**.

The Graylog input will be exercised when the pipeline processes its first alert with logs available in the configured time window. Verification happens in Section 12. If you need to verify Graylog API reachability before that, you can hit the API with `curl` from the jrSOCtriage host.

---

## Section 8: Configure Graylog Output (GELF Shipper)

### What we are doing, and why

After jrSOCtriage assigns a verdict to an alert, it ships the alert plus the verdict to Graylog as a GELF UDP message. This gives you a single searchable record in Graylog of every alert and what jrSOCtriage decided about it. Without this, SUPPRESS verdicts have no paper trail, and your only visibility into the pipeline is email notifications and the local log file.

This is not optional for any production deployment. You need this audit trail.

The destination is a separate Graylog input from the API endpoint configured in Section 7. The API is HTTP and is for reading. The GELF input is UDP and is for writing.

### Steps

1. In Graylog, create a GELF UDP input. Go to **System** → **Inputs** → **Launch new input** → select **GELF UDP** from the dropdown → **Launch**. Give it a title (`jrSOCtriage-input` is fine), leave the bind address as `0.0.0.0`, and set the port. The default GELF UDP port is `12201`. Click **Save**. The new input should show as "RUNNING".

2. Note the IP address and port of the Graylog server. The IP is whatever resolves to your Graylog host from the jrSOCtriage host's network. The port is `12201` unless you changed it.

3. In the web interface, on the **Config** tab, in the **Sources** card, in the **Graylog Output** section (the one labeled "ship verdicts as GELF"):
   - Toggle **Enabled** on.
   - In the **GELF Host** field, type the IP address or hostname of the Graylog server.
   - In the **GELF Port** field, type the port number (`12201` unless changed).

4. Optional: if more than one jrSOCtriage install ships to the same Graylog (several security domains, or several client organizations), go to the **Processing, LLM & Etc.** sub-tab of the Config tab and fill in the **Deployment** card (`jrsoc_org` and `jrsoc_security_domain`). Every record the install ships carries these two values, so each install's alerts can be searched and streamed separately. With a single install you can leave them blank; records then ship with `N/A`.

5. Click **Save Config**.

6. After the pipeline starts in Section 12, verify shipping by going to Graylog's **Search** view and searching for `_exists_:jrsoc_org`. Every record jrSOCtriage ships carries that field (as `N/A` if the Deployment card is blank), so alerts should appear there as the pipeline processes them.

---

## Section 9: Configure Email Notifications

### What we are doing, and why

For NOTIFY-grade alerts (verdicts the LLM thinks need a human's attention), jrSOCtriage can send email notifications. NOTE-grade alerts (operationally interesting but not urgent) can also email but most operators leave that off and use Graylog saved searches instead. SUPPRESS verdicts never email.

You need an SMTP server or relay reachable from the jrSOCtriage host. Common options: a self-hosted Postfix or Exim, an internal corporate SMTP relay, or a transactional email service like Mailgun, Sendgrid, or Amazon SES. 

### Steps

1. Gather your SMTP details:
   - Server hostname or IP
   - Port (typically `25`, `465`, or `587`)
   - Username and password (if your SMTP requires auth)
   - From-address (the address jrSOCtriage will send as)
   - To-addresses (where NOTIFY emails should go)

2. In the web interface, on the **Config** tab, in the **Email** card:
   - Toggle **Enabled** on.
   - In the **SMTP Host** field, type the SMTP server hostname or IP.
   - In the **SMTP Port** field, type the port.
   - In the **SMTP Username** field, type the username (leave blank if no auth).
   - In the **SMTP Password** field, type the password (leave blank if no auth).
   - In the **Use TLS** toggle, enable for ports 465/587 (most common).
   - In the **From Address** field, type the sender address.
   - In the **To Address (NOTIFY)** field, type the recipient address for NOTIFY alerts. For multiple recipients, comma-separate.
   - In the **To Address (NOTE)** field, leave blank to disable NOTE emails (recommended), or enter an address for verbose mode.
   - In the **Subject Prefix (NOTIFY)** field, leave the default `[jrSOC ALERT]` or customize.
   - In the **Subject Prefix (NOTE)** field, leave the default `[jrSOC NOTE]` or customize.

3. Click **Save Config**.

Email will be exercised for real when the first NOTIFY-grade alert is processed in Section 12. There is no standalone email test feature in the current release. If you want to verify SMTP works before relying on a real alert, use a separate tool like `swaks` from the jrSOCtriage host:

```bash
swaks --to your-notify-address@example.com --from jrsoc@yourdomain --server your-smtp-host:port
```

If `swaks` reaches the destination, jrSOCtriage with the same SMTP settings will too.

---

## Section 10: Optional — Configure Zeek and ntopng

### What we are doing, and why

Zeek and ntopng are optional but highly recommended. Zeek provides per-flow records (connection details, DNS queries, NTLM events) that the LLM can correlate with alerts. ntopng provides L7 protocol identification for active flows (TLS.Azure, HTTP.Google) which helps the LLM distinguish "destination is a known cloud service" from "destination is an unknown IP."

Both run on a SPAN/mirror port that sees your network traffic. You configure them once at the network level, then point jrSOCtriage at their outputs.

If you have not deployed Zeek or ntopng, skip this section. You can always add them later.

### Steps for Zeek

1. Verify Zeek is running and writing logs. The standard log directory is `/opt/zeek/logs/current` for current logs and `/opt/zeek/logs/<date>/` for archived logs. Adjust paths if your install differs.

2. In the web interface, on the **Config** tab, in the **Sources** card, in the **Zeek** section:
   - Toggle **Enabled** on.
   - In the **Current Log Directory** field, type the path to the directory containing live Zeek logs (e.g., `/opt/zeek/logs/current`).
   - In the **Archive Log Directory** field, type the parent directory containing dated subdirectories (e.g., `/opt/zeek/logs`). Leave blank to default to the parent of the current directory.

3. Click **Save Config**.

### Steps for ntopng

1. Verify ntopng is running. Identify the interface ID (`ifid`) for the SPAN interface. In ntopng's web UI, this is shown next to each interface name. Common values are 1 or 2.

2. Create an ntopng API user (or use an existing one). The default `admin` user works for testing.

3. In the web interface, on the **Config** tab, in the **Sources** card, in the **ntopng** section:
   - Toggle **Enabled** on.
   - In the **Endpoint** field, type the ntopng web URL (e.g., `http://ntopng.lab.local:3000`).
   - In the **Interface ID** field, type the SPAN interface ID number.
   - In the **Username** field, type the ntopng username.
   - In the **Password** field, type the ntopng password.
   - In the **Verify SSL** toggle, enable for valid TLS certs; disable otherwise.

4. Click **Save Config**.

---

## Section 11: Optional — Configure Anonymization

### What we are doing, and why

If you use cloud LLMs (Anthropic, OpenAI, Gemini) and your alerts contain identifying information (real usernames, internal hostnames, internal IPs), anonymization replaces those identifiers with aliases before the prompt is sent. After the LLM responds, the aliases are mapped back to real values for your records.

This is recommended for any deployment using cloud LLMs in environments with privacy or compliance concerns. For pure-local deployments (llama.cpp or Ollama), it is unnecessary overhead.

### Steps

1. In the web interface, click the **Anonymization** tab.

2. Toggle **Enabled** on at the top.

3. Choose anonymization granularity:
   - **Anonymize Usernames**: replaces real usernames with `user-1`, `user-2`, etc.
   - **Anonymize Internal IPs**: replaces real internal IPs with `10.6.0.x` aliases.
   - **Anonymize Hostnames**: replaces real hostnames with `host-1`, `host-2`, etc.

4. The mappings are persisted in `users.json`, `domain.json`, and `ip_aliases.json` so aliases are stable across pipeline runs. View and edit them on the **Users**, **Networks**, and other sub-tabs of the Anonymization tab.

5. Click **Save Anonymization**.

6. The pipeline will pick up changes on the next alert. You can verify alias substitution worked by examining the prompt log if `logging.prompt_log_mode` is set to `anonymized`.

---

## Section 12: Start and Verify the Pipeline

### What we are doing, and why

With configuration saved, start the pipeline service from the interface, watch it work, and confirm alerts are being processed end-to-end.

### Steps

1. In the web interface, click the **Restart** tab and click **Restart jrsoctriage**. This starts the pipeline service (restart starts a stopped service) and shows its first lines of startup output, so configuration errors show up immediately.

2. Click the **Journal** tab and click **Start**. Live log lines stream into the panel as the pipeline processes alerts. You can follow the same log from a shell with `sudo journalctl -u jrsoctriage -f`. Within a poll cycle or two you should see lines like:

   ```
   [INFO] __main__: Pipeline ready - entering main loop
   [INFO] __main__: Cycle 1: N new alert(s)
   [INFO] llm_caller: Sending prompt (N chars) to LLM (strategy=fallback)
   [INFO] llm_caller: [endpoint-name] model responded in N.Ns (N chars)
   [INFO] gelf_shipper: Shipped to Graylog: RULE|HOST gelf_gap_s=... process_time_s=...
   [INFO] __main__: Triage: RULE|HOST | [level] VERDICT / CONFIDENCE
   ```

   On a new install, expect many `Escalation override ... first seen in 14-day window` lines at first: the database has no history yet, so the first occurrence of every rule goes to the LLM. This tapers off as history builds.

3. Trigger a test alert to verify the NOTIFY → email path. The simplest test: SSH into a host with a Wazuh agent and run a deliberately-failing login or another action that triggers a known rule. Within a minute, you should see:
   - The alert appear in the Journal tab
   - A NOTIFY email arrive at your configured address (if the LLM verdict was NOTIFY)
   - The alert appear in Graylog under `_exists_:jrsoc_org`

4. If something does not work, the Journal tab and the systemd journal (`sudo journalctl -u jrsoctriage -f`) are your primary debugging tools. See `running_instructions.txt` → TROUBLESHOOTING for common issues. After changing configuration, use **Restart** again to apply it.

---

## Section 13: Confirm the Services Start on Boot

### What we are doing, and why

Both services were enabled in Section 3, so systemd starts them on boot and restarts them if they crash. This is a quick check that nothing was missed.

### Steps

1. Confirm both services are enabled and running:

   ```bash
   sudo systemctl is-enabled jrsoctriage jrsoctriage-interface
   sudo systemctl status jrsoctriage jrsoctriage-interface --no-pager
   ```

   Both should report `enabled` and `Active: active (running)`.

2. Optionally reboot the host and repeat step 1 to prove both come back on their own.

---

## Section 14: Day-2 Operations

### What we are doing, and why

After initial setup, normal operation involves adding hosts as your network changes, refining rules as you learn what to suppress, and watching the journal for unexpected behavior. This section is a quick reference, not a deep dive.

### Adding hosts

1. In the web interface, click the **Hosts** tab.
2. Click **Add Host**.
3. Fill in the fields and click **Save Hosts**.
4. No restart needed — the pipeline picks up `hosts.json` changes dynamically.

### Editing rules

1. In the web interface, click the **Rules** tab.
2. Click **Add Rule** to suppress a noisy alert pattern, or **Edit** an existing rule.
3. Click **Save Rules**.
4. **Restart the pipeline** to apply rule changes:

   ```bash
   sudo systemctl restart jrsoctriage
   ```

   Or use the Restart button on the **Restart** tab in the interface.

### Adding interface users

The current release supports terminal-based user management for the web interface:

```bash
cd /path/to/jrsoctriage
sudo ./venv/bin/python3 interface.py --add-user
```

This prompts for username, password, and TOTP setup, appending to the existing auth file. GUI-based user management is planned for a future release.

### Watching the pipeline

- **Journal tab** in the web interface: live tail of the pipeline log with filter controls.
- **Restart tab**: the **Restart jrsoctriage** button captures the first 60 lines of startup output, useful when debugging service start issues.
- `sudo journalctl -u jrsoctriage -f` from the command line for the same data as the Journal tab.

### Updating jrSOCtriage

When a new release is available:

```bash
cd /path/to/jrsoctriage
git pull            # if installed from git
sudo bash setup.sh  # safe to re-run; updates dependencies and systemd/ unit files
sudo systemctl restart jrsoctriage jrsoctriage-interface
```

`setup.sh` never edits the repository's own files, so `git pull` applies cleanly. It rewrites the unit files in `systemd/`, but leaves the installed copies in `/etc/systemd/system` alone — that is where local changes such as `--port` belong. If a release changes the unit files, `setup.sh` tells you and shows the `diff` command to compare them; copy the new version over only if you want it.

**Updating from 1.1.8 or earlier:** older versions of `setup.sh` edited the tracked unit files in place, so the first `git pull` after upgrading stops with "Your local changes ... would be overwritten". Discard those generated edits first, once:

```bash
git checkout -- jrsoctriage.service jrsoctriage-interface.service setup.sh
git pull
sudo bash setup.sh
```

If `interface.py` or any pipeline module changed, both services need restart. Configuration changes through the web interface do not need a restart unless they touch rules.json, the LLM endpoints, or other restart-required settings (see the NOTE in `running_instructions.txt`).

---

## Where to go next

- `readme.md` — project overview and design philosophy
- `running_instructions.txt` — full config schema, troubleshooting, advanced topics
- `interface_guide.txt` — tab-by-tab reference for every field in the web interface
- `LICENSE` — usage terms (this is source-available, not open-source — read before deploying commercially)
