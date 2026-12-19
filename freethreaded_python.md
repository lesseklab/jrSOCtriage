# Running the jrSOCtriage pipeline on free-threaded Python (3.14t)

## When you need it

The pipeline runs one thread per worker. On the standard Python build, every worker thread adds overhead to every
alert, because threads take turns on a single lock (the GIL) and every handoff costs time. The overhead grows with the
number of threads — though not in proportion — and all of it has to fit within one CPU core, however many cores the
machine has. Workers waiting on the LLM cost almost nothing; idle workers are what add the overhead. At very high worker
counts, or on processors with many slower cores, that one core runs out. The free-threaded build (3.14t) removes the
lock and spreads the work across cores.

Measured on a current desktop-class CPU (AMD Zen 5), the overhead came to about 0.85 ms per alert at 20 workers, 1.25 ms
at 50 and 2.55 ms at 260. CPUs with similar single-core performance should land near the same figures; slower cores
reach the limit sooner.

Use the standard build unless one of these applies:

- **You need more than 260 workers** (the limit measured on a consumer Zen 5 CPU) — count Max Workers plus burst
  capacity, because that is how many workers a surge can bring up.
- **The pipeline is reaching 100% of one CPU core.** To check, run
  `top -p $(systemctl show -p MainPID --value jrsoctriage)` during a busy period and watch the `%CPU` column
  (100% = one full core). This check works on any hardware.

If either applies, switch the pipeline to the free-threaded build. It doesn't make small pools faster: below that
point the standard build uses the same or slightly less CPU.

## What runs on which Python

| Component | Python |
|---|---|
| Pipeline (`main.py`, `jrsoctriage.service`) | free-threaded `python3.14t` when you need it (see above); standard `python3` otherwise |
| Web interface (`interface.py`, `jrsoctriage-interface.service`) | its own venv on standard `python3` — no change |

## Where this fits in an install

Do the normal install first, then switch the pipeline to 3.14t, then start it:

1. **Run `sudo bash setup.sh` as usual** and copy the unit files it writes, as its next steps say. This puts the web
   interface in its venv on the standard Python, which is where it stays.
2. **Start the web interface and configure the pipeline.** Don't start the pipeline yet.
3. **Follow Steps 1–4 below** to install 3.14t and point the pipeline service at it.
4. **Start the pipeline from the web interface:** open the **Restart** panel and restart. It reloads systemd, starts the
   service and shows the startup output. Then open the **Journal** panel and check for problems; the pipeline's lines
   should be tagged `python3.14t[pid]`. (From a shell: `sudo systemctl start jrsoctriage`.)

Re-running `setup.sh` later (for example after an update) is safe: it never edits the installed unit in
`/etc/systemd/system`. It will report that its copy in `./systemd/` differs from the installed one — expected, because
the installed one points at 3.14t. Don't copy its version over, or the pipeline goes back to the standard Python.

## Step 1 — Install free-threaded Python 3.14t

**Pick ONE route below.** Each route installs the `python3.14t` interpreter alongside the system Python and makes sure
it has pip. The pipeline runs on this interpreter directly — no venv (only the web interface uses a venv). No
jrSOCtriage packages are installed yet; that is Step 2.

| Route | Interpreter path (used in Steps 2–4) |
|---|---|
| A — Fedora / RHEL package | `/usr/bin/python3.14t` |
| B — build from source | `/usr/local/bin/python3.14t` |

### Route A — Fedora 42 / 43 / 44, RHEL 9.8 / 10.2 or Rocky Linux 9 / 10: distribution package (no compiling)
Tested on Fedora 44 (python3.14-freethreading 3.14.10): install, packages, GIL check and service switch.

**What this block does:** installs Fedora's prebuilt free-threaded interpreter as `/usr/bin/python3.14t`, then adds pip
to it if it doesn't already have it.
```
# 1. install the interpreter
sudo dnf install python3.14-freethreading
# 2. make sure it has pip (prints pip's version; installs pip first if missing)
python3.14t -m pip --version || sudo python3.14t -m ensurepip
```
Fedora builds this interpreter without pip, so the first part prints `No module named pip` and `ensurepip` then installs it.
That message is expected. Packages installed with `sudo` go to `/usr/local/lib/python3.14t/site-packages`.
RHEL and Rocky only: the package is in the CodeReady Linux Builder (CRB) repository, which is off by default. Enable it
before step 1 (not tested on RHEL or Rocky):
```
# RHEL
sudo subscription-manager repos --enable codeready-builder-for-rhel-$(rpm -E '%{rhel}')-$(uname -m)-rpms
# Rocky Linux
sudo dnf config-manager --set-enabled crb
```

### Route B — any Linux (Ubuntu / Debian, or Fedora / RHEL without the package): build from source
Tested on an Ubuntu LTS VM.

3.14.11 is the current 3.14 release as of 2026-12-14; check python.org for a newer one. Pick the block for your OS.

Ubuntu / Debian:

**What this block does:** installs the compilers and libraries needed to build Python (apt), downloads the
Python 3.14.11 source to `/tmp`, builds it with the GIL disabled, installs it as `/usr/local/bin/python3.14t` (pip
included), and checks that `sqlite3`, `ssl` and `zlib` were built in. The build takes several minutes.
```
# 1. build tools and libraries
sudo apt install build-essential libssl-dev zlib1g-dev libsqlite3-dev libffi-dev libbz2-dev liblzma-dev \
                 libreadline-dev libncursesw5-dev uuid-dev
# 2. download and unpack the source
cd /tmp
curl -LO https://www.python.org/ftp/python/3.14.11/Python-3.14.11.tar.xz
tar xf Python-3.14.11.tar.xz
cd Python-3.14.11
# 3. build with the GIL disabled and install as python3.14t (does not replace system python3)
./configure --disable-gil --enable-optimizations --with-lto
make -j"$(nproc)"
sudo make altinstall
# 4. confirm the modules jrSOCtriage needs were built in -- must print ok
/usr/local/bin/python3.14t -c "import sqlite3, ssl, zlib; print('ok')"
```

Fedora / RHEL:

**What this block does:** installs the compilers and libraries needed to build Python (dnf), downloads the
Python 3.14.11 source to `/tmp`, builds it with the GIL disabled, installs it as `/usr/local/bin/python3.14t` (pip
included), and checks that `sqlite3`, `ssl` and `zlib` were built in. The build takes several minutes.
```
# 1. build tools and libraries
sudo dnf install gcc make openssl-devel zlib-devel sqlite-devel libffi-devel bzip2-devel xz-devel \
                 readline-devel ncurses-devel libuuid-devel
# 2. download and unpack the source
cd /tmp
curl -LO https://www.python.org/ftp/python/3.14.11/Python-3.14.11.tar.xz
tar xf Python-3.14.11.tar.xz
cd Python-3.14.11
# 3. build with the GIL disabled and install as python3.14t (does not replace system python3)
./configure --disable-gil --enable-optimizations --with-lto
make -j"$(nproc)"
sudo make altinstall
# 4. confirm the modules jrSOCtriage needs were built in -- must print ok
/usr/local/bin/python3.14t -c "import sqlite3, ssl, zlib; print('ok')"
```

If step 4 fails, a development package was missing: the build finishes without `ssl` or `sqlite3` rather than stopping.
Install the missing package and run steps 3–4 again.

Not recommended: uv's prebuilt 3.14t marks itself "externally managed", so pip refuses to install into it directly. It
only works with a venv, which isn't how the pipeline runs.

## Step 2 — Install jrSOCtriage's Python packages into the interpreter

**What this block does:** sets `py` to your interpreter from Step 1, upgrades its pip (optional), then installs
everything in `requirements.txt` for that interpreter only — the system `python3` is untouched. `sudo` is needed because
the packages go into a system location.
```
# 1. your interpreter from Step 1 (Route A: /usr/bin/python3.14t   Route B: /usr/local/bin/python3.14t)
py=/usr/bin/python3.14t
# 2. optional: upgrade pip
sudo $py -m pip install --upgrade pip
# 3. install jrSOCtriage's packages
sudo $py -m pip install -r /opt/jrsoctriage/requirements.txt
```
pip prints a warning about running as root and suggests a virtual environment. That's expected here: the service runs
as root on this interpreter, and installing for `python3.14t` doesn't touch the system `python3`'s packages.
Change `/opt/jrsoctriage` if jrSOCtriage lives elsewhere. Step 3 uses `$py`, so run it in the same terminal as Step 2. Step 4 sets `py` itself.

What that installs:

### Pipeline (must work on 3.14t)
| Package | Why | Compiled code | 3.14t |
|---|---|---|---|
| `requests` >= 2.28 | all HTTP: Graylog, LLM endpoints, AbuseIPDB, GeoIP, ntopng | no | works (tested) |
| `urllib3`, `idna`, `certifi` | installed with requests | no | works (tested) |
| `charset-normalizer` | installed with requests | yes, ships 3.14t wheels | works, GIL stays off (tested) |
| `dnspython` >= 2.8 | reverse DNS | no | works (tested) |

Everything else is the Python standard library. `pip install -r requirements.txt` installs the full list.

### Web interface (stays on standard Python)
`Flask` 3.x (with Werkzeug, Jinja2, MarkupSafe, itsdangerous, click, blinker), `bcrypt`, `pyotp`, `qrcode`, `requests`,
`dnspython` — from `interface_requirements.txt`.

## Step 3 — Check the GIL is off

If any compiled package lacks free-threading support, Python quietly turns the GIL back on when it loads. **What this block does:**
loads your interpreter with the pipeline's packages and prints whether the GIL is on. Nothing is changed.

```
$py -c "import requests, dns.resolver, sqlite3, json, sys; print('GIL enabled:', sys._is_gil_enabled())"
```

It must print `GIL enabled: False`. Check again after every dependency upgrade.

## Step 4 — Switch the pipeline service

**What this block does:** sets `py` to your interpreter, stops if it is empty, finds the jrsoctriage unit file, saves a
backup copy next to it (only if there isn't one already, so a second run can't overwrite the original), changes
`ExecStart` to your 3.14t interpreter, shows the changed line and reloads systemd. It does **not** start or restart
jrSOCtriage — that's the last step in "Where this fits" above.
```
# 1. your interpreter from Step 1 (Route A: /usr/bin/python3.14t   Route B: /usr/local/bin/python3.14t)
py=/usr/bin/python3.14t
[ -x "$py" ] || { echo "py is not set to an installed interpreter -- stop"; false; } &&
# 2. find the unit file; back it up only if no backup exists yet
u=$(systemctl show -p FragmentPath --value jrsoctriage) &&
{ [ -e "$u.gil-backup" ] || sudo cp -p "$u" "$u.gil-backup"; } &&
# 3. point ExecStart at the 3.14t interpreter and show the result
sudo sed -i "s#^ExecStart=[^ ]*python[^ ]* #ExecStart=$py #" "$u" &&
sudo grep -n "^ExecStart" "$u" &&
# 4. tell systemd the unit changed (does not start the service)
sudo systemctl daemon-reload
```
When the service is started, its journal lines are tagged `python3.14t[pid]` instead of `python3[pid]` — that confirms
it's running on the free-threaded build.
To go back to the standard build (restores
the backup; restart the service afterwards if it's running): `sudo cp -p "$u.gil-backup" "$u" && sudo systemctl daemon-reload`.

SELinux (Fedora / RHEL): if the service fails to start with a permission error, check `sudo ausearch -m avc -ts recent` (not tested).

## What to expect

- It doesn't make small pools faster: below the point in "When you need it", the standard build used the same or
  slightly less CPU in testing.
- It uses more memory than the standard build: up to ~1.9 GB at 220 workers in testing. Size RAM for that.
- It shows more forced (scheduler) switches, ~18–20k/s at 220 workers on 4 vCPUs. That is threads sharing too few
  cores, not lock contention. Sizing the pool to the real LLM load reduces it.
- Falling behind costs memory on either build: a backlog is held in memory until it's processed (see the memory
  question in `faq.md`).
