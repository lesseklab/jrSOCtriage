#!/usr/bin/env bash
# jrSOCtriage interface setup
#
# Sets up both halves of a jrSOCtriage install.
#
# The pipeline (main.py) runs on SYSTEM Python so the systemd unit can
# find it when running as root. It needs two third-party packages,
# `requests` and `dnspython`, which this script installs system-wide
# from requirements.txt.
#
# The web interface (interface.py) runs from a venv at ./venv so its
# Flask/bcrypt/pyotp/qrcode dependencies do not pollute system Python.
#
# This script:
#   1. Verifies Python 3.12+ is installed (3.13 and 3.14 formally tested)
#   2. Verifies every runtime module is present
#   3. Installs PIPELINE dependencies system-wide (requirements.txt)
#   4. Creates a Python venv at ./venv
#   5. Installs INTERFACE dependencies into it (interface_requirements.txt)
#   6. Sets restrictive permissions (mode 600) on existing config files
#   7. Initializes state files from their .sample templates
#   8. Writes systemd unit files with the real install path to ./systemd/
#      (the tracked unit files are templates and are never edited, so
#      `git pull` stays clean when you update)
#   9. Smoke-tests that both halves actually import
#  10. On a fresh install, creates the first web-interface admin user
#  11. Prints next steps (last, so they stay on screen)
#
# Re-running this script is safe — it skips work that's already done. To
# update an existing install: git pull, then sudo bash setup.sh again.
#
# Override the Python binary with: PYTHON_BIN=python3.14 bash setup.sh

set -euo pipefail

INSTALL_DIR="$(pwd)"
VENV_DIR="$INSTALL_DIR/venv"
PYTHON_BIN="${PYTHON_BIN:-python3}"

# The pipeline service runs as root (User=root in jrsoctriage.service), so its
# dependencies must be installed into ROOT's system Python, and the import
# checks must run as root to prove what the service will actually see. The
# systemd install steps at the end also need root. Rather than sprinkle sudo
# through the script and hope the invoking user has cached credentials,
# require the whole thing to run as root and fail early if it is not.
#
# The one wrinkle: a root-owned venv is fine (systemd runs the interface as
# root too), so nothing here needs to drop privileges.
if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run this script as root."
    echo
    echo "The pipeline service runs as root, so its Python dependencies must be"
    echo "installed into root's system Python and verified as root. Re-run with:"
    echo
    echo "    sudo bash setup.sh"
    echo
    echo "    # or, to select an interpreter:"
    echo "    sudo PYTHON_BIN=python3.14 bash setup.sh"
    exit 1
fi

echo "==============================================="
echo "  jrSOCtriage interface setup"
echo "==============================================="
echo "  Install dir : $INSTALL_DIR"
echo "  Python      : $PYTHON_BIN"
echo

# --- Check Python version ----------------------------------------------------
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    echo "ERROR: $PYTHON_BIN not found. Install Python 3.12 or newer and retry."
    exit 1
fi

# Resolve to an absolute path. The systemd unit needs a real path, and it
# must be THIS interpreter — otherwise PYTHON_BIN=python3.14 would install and
# test against 3.14 while the service quietly ran something else.
PYTHON_ABS="$(command -v "$PYTHON_BIN")"

PY_VERSION=$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
PY_MAJOR=$("$PYTHON_BIN" -c 'import sys; print(sys.version_info.major)')
PY_MINOR=$("$PYTHON_BIN" -c 'import sys; print(sys.version_info.minor)')

if [ "$PY_MAJOR" -lt 3 ] || { [ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -lt 12 ]; }; then
    echo "ERROR: Python $PY_VERSION found, but jrSOCtriage requires 3.12+."
    echo "Formally tested versions: 3.13, 3.14. Install one of those and retry."
    exit 1
fi

# Warn on 3.12 (untested but probably works) and on anything beyond 3.14
# (forward-compat unknown).
if [ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -eq 12 ]; then
    echo "[!!] Python $PY_VERSION found. This version has not been formally"
    echo "     tested. Formally tested versions: 3.13, 3.14. Continuing anyway"
    echo "     since the version is above the minimum requirement."
elif [ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -gt 14 ]; then
    echo "[!!] Python $PY_VERSION found, which is newer than the most recently"
    echo "     tested version (3.14). Forward compatibility is not guaranteed."
fi

echo "[OK] Python $PY_VERSION"

# --- Required source files ---------------------------------------------------
# Every runtime module is listed explicitly. An incomplete distribution is
# otherwise invisible until the service starts and fails on an import deep
# in a call path — check it here, where the error can say something useful.
REQUIRED_FILES="
requirements.txt
interface_requirements.txt
main.py
interface.py
anonymize.py
burst.py
correlation.py
credstore.py
database.py
dedup.py
email_sender.py
enrich.py
gelf_shipper.py
graylog_fetch.py
http_session.py
ingest.py
lag_logger.py
llm_caller.py
llm_test.py
maintenance.py
merge_hosts.py
model_support.py
ntopng_fetch.py
prompt_builder.py
rules.py
run_summary.py
wazuh_import.py
zeek_fetch.py
"

MISSING=""
for f in $REQUIRED_FILES; do
    if [ ! -f "$INSTALL_DIR/$f" ]; then
        MISSING="$MISSING $f"
    fi
done

if [ -n "$MISSING" ]; then
    echo "ERROR: the following required files are missing from $INSTALL_DIR:"
    for f in $MISSING; do
        echo "    $f"
    done
    echo
    echo "Either this is not the jrSOCtriage source directory, or the"
    echo "distribution is incomplete. Re-download or re-clone before retrying."
    exit 1
fi

echo "[OK] Source files present"

# Templates are only fatal when the corresponding working file is ALSO
# absent — that is the case where the operator ends up with no config at
# all. If the working file already exists, a missing template is harmless
# (nothing would be copied anyway) and re-running setup must not fail.
TEMPLATE_FATAL=""
for f in config hosts roles rules users domain anonymization; do
    [ -f "$INSTALL_DIR/${f}.json" ] && continue
    FOUND=""
    for candidate in "${f}.json.sample" "${f}_json.sample" "${f}_json_sample.txt"; do
        [ -f "$INSTALL_DIR/$candidate" ] && FOUND=1 && break
    done
    [ -z "$FOUND" ] && TEMPLATE_FATAL="$TEMPLATE_FATAL ${f}.json.sample"
done

if [ -n "$TEMPLATE_FATAL" ]; then
    echo "ERROR: no template found for these state files, and no working copy"
    echo "       exists either — the install would have no configuration:"
    for f in $TEMPLATE_FATAL; do
        echo "    $f"
    done
    echo
    echo "Re-download or re-clone the distribution before retrying."
    exit 1
fi

# Service files are not fatal: an operator who has already installed them
# under /etc/systemd/system may reasonably have removed the local copies.
for f in jrsoctriage.service jrsoctriage-interface.service; do
    if [ ! -f "$INSTALL_DIR/$f" ]; then
        echo "[!!] $f not found. Systemd installation instructions at the end"
        echo "     of this script will not apply until you restore it."
    fi
done

# --- Install PIPELINE dependencies system-wide -------------------------------
# The pipeline runs under /usr/bin/python3 as root via systemd, so its
# dependencies must be on the system interpreter, not in the venv.
# Newer distros mark system Python as externally managed (PEP 668) and
# refuse a plain pip install; retry with --break-system-packages, which is
# the documented escape hatch for exactly this case.
echo "[..] Installing pipeline dependencies system-wide (requirements.txt)"
if "$PYTHON_BIN" -m pip install -r "$INSTALL_DIR/requirements.txt" --quiet 2>/dev/null; then
    echo "[OK] pipeline dependencies installed"
elif "$PYTHON_BIN" -m pip install -r "$INSTALL_DIR/requirements.txt" \
        --break-system-packages --quiet 2>/dev/null; then
    echo "[OK] pipeline dependencies installed (--break-system-packages)"
else
    echo "[!!] Could not install pipeline dependencies automatically."
    echo "     Install them by hand before starting the pipeline service:"
    echo "         sudo $PYTHON_BIN -m pip install -r requirements.txt --break-system-packages"
    echo "     or via your distro packages:"
    echo "         sudo apt install python3-requests python3-dnspython"
    echo "         sudo dnf install python3-requests python3-dns"
fi

# --- Create venv -------------------------------------------------------------
if [ -d "$VENV_DIR" ] && [ -f "$VENV_DIR/bin/python3" ]; then
    echo "[OK] venv already exists at $VENV_DIR"
else
    echo "[..] Creating venv at $VENV_DIR"
    "$PYTHON_BIN" -m venv "$VENV_DIR"
    echo "[OK] venv created"
fi

# --- Upgrade pip first -------------------------------------------------------
echo "[..] Upgrading pip in venv"
"$VENV_DIR/bin/pip" install --upgrade pip --quiet
echo "[OK] pip upgraded"

# --- Install interface dependencies ------------------------------------------
echo "[..] Installing interface dependencies (interface_requirements.txt)"
"$VENV_DIR/bin/pip" install -r "$INSTALL_DIR/interface_requirements.txt" --quiet
echo "[OK] interface dependencies installed"

# --- Lock down permissions on existing config files --------------------------
echo "[..] Setting mode 600 on sensitive files (if they exist)"
for f in config.json interface_auth.json hosts.json rules.json users.json domain.json ip_aliases.json anonymization.json; do
    if [ -f "$INSTALL_DIR/$f" ]; then
        chmod 600 "$INSTALL_DIR/$f" 2>/dev/null || sudo chmod 600 "$INSTALL_DIR/$f"
        echo "    chmod 600 $f"
    fi
done
echo "[OK] permissions checked"

# --- Initialize state files from .sample if missing --------------------------
# <name>.json.sample files in the distribution are templates. On first install,
# copy each into its working <name>.json so the operator has a starting point.
# Existing working files are never overwritten — the guard is the [ ! -f ]
# test below, so re-running this script is safe.
#
# Older distributions shipped these templates under several inconsistent
# names (name_json.sample, name_json_sample.txt). Those alternatives are
# accepted here so an upgrade-in-place from such a tree still initializes.
echo "[..] Initializing state files from samples (if missing)"
SAMPLES_FOUND=0
for f in config hosts roles rules users domain anonymization; do
    TARGET="$INSTALL_DIR/${f}.json"
    [ -f "$TARGET" ] && continue

    SRC=""
    for candidate in "${f}.json.sample" "${f}_json.sample" "${f}_json_sample.txt"; do
        if [ -f "$INSTALL_DIR/$candidate" ]; then
            SRC="$INSTALL_DIR/$candidate"
            break
        fi
    done

    if [ -n "$SRC" ]; then
        cp "$SRC" "$TARGET"
        chmod 600 "$TARGET" 2>/dev/null || sudo chmod 600 "$TARGET"
        echo "    initialized ${f}.json from $(basename "$SRC")"
        SAMPLES_FOUND=$((SAMPLES_FOUND + 1))
    fi
done

if [ "$SAMPLES_FOUND" -eq 0 ]; then
    echo "    (nothing to initialize — working files already present)"
fi
echo "[OK] state files checked"

# --- systemd unit files -------------------------------------------------------
# jrsoctriage.service and jrsoctriage-interface.service in the repo are
# templates (default install path /opt/jrsoctriage). Write copies with this
# install's real paths into ./systemd/, which git ignores. The tracked files
# are left untouched so `git pull` never conflicts on them. Local changes
# (for example --port on the interface) belong in the installed copies in
# /etc/systemd/system, which this script never touches.
UNIT_DIR="$INSTALL_DIR/systemd"
echo "[..] Writing systemd unit files for this install to $UNIT_DIR/"
mkdir -p "$UNIT_DIR"

if [ -f "$INSTALL_DIR/jrsoctriage.service" ]; then
    sed -e "s|^WorkingDirectory=.*|WorkingDirectory=$INSTALL_DIR|" \
        -e "s|^ExecStart=.*|ExecStart=$PYTHON_ABS main.py|" \
        "$INSTALL_DIR/jrsoctriage.service" > "$UNIT_DIR/jrsoctriage.service"
    echo "    wrote systemd/jrsoctriage.service (ExecStart=$PYTHON_ABS main.py)"
else
    echo "    WARNING: jrsoctriage.service template not found"
fi

if [ -f "$INSTALL_DIR/jrsoctriage-interface.service" ]; then
    sed -e "s|^WorkingDirectory=.*|WorkingDirectory=$INSTALL_DIR|" \
        -e "s|^ExecStart=.*interface.py.*|ExecStart=$VENV_DIR/bin/python3 interface.py|" \
        "$INSTALL_DIR/jrsoctriage-interface.service" > "$UNIT_DIR/jrsoctriage-interface.service"
    echo "    wrote systemd/jrsoctriage-interface.service"
else
    echo "    WARNING: jrsoctriage-interface.service template not found"
fi

echo "[OK] service files written"

# --- Smoke test --------------------------------------------------------------
# Two checks, because neither alone is sufficient.
#
# (1) Resolve the LOCAL import graph statically. main.py imports its sibling
#     modules INSIDE functions rather than at module level, so `import main`
#     succeeds even when half the distribution is missing — an omitted module
#     then surfaces only when the service starts and hits that code path.
#     Walking the AST finds those deferred imports; a plain import cannot.
#     This is the check that would have caught the missing lag_logger.
#     The pipeline modules are resolved with system Python (what the
#     pipeline service runs) and interface.py with the venv Python (what
#     the interface service runs), so the interface's Flask/bcrypt/pyotp/
#     qrcode are not required in system Python.
#
# (2) Import each pipeline module for real, which is what catches a missing
#     third-party dependency.
echo "[..] Verifying the distribution is complete"
SMOKE_FAIL=0

RESOLVE_PY=$(cat <<'SMOKE_PY'
import ast
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
mode = sys.argv[2]           # "pipeline" or "interface"
local = {p.stem for p in root.glob("*.py")}
missing = set()

if mode == "interface":
    targets = [root / "interface.py"]
else:
    targets = [p for p in sorted(root.glob("*.py")) if p.name != "interface.py"]

for path in targets:
    try:
        tree = ast.parse(path.read_text())
    except SyntaxError as exc:
        print("SYNTAX %s: %s" % (path.name, exc))
        continue

    guarded = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Try):
            for inner in ast.walk(node):
                guarded.add(id(inner))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [a.name.split(".")[0] for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module.split(".")[0]]
        else:
            continue
        if id(node) in guarded:
            continue
        for name in names:
            if name in local:
                continue
            if (root / (name + ".py")).exists():
                continue
            try:
                __import__(name)
            except ImportError:
                missing.add("%s needs %s" % (path.name, name))
            except Exception:
                pass

for item in sorted(missing):
    print("MISSING " + item)
SMOKE_PY
)
RESOLVE=$( { "$PYTHON_BIN" -c "$RESOLVE_PY" "$INSTALL_DIR" pipeline;
             "$VENV_DIR/bin/python3" -c "$RESOLVE_PY" "$INSTALL_DIR" interface; } 2>&1 )

if [ -n "$RESOLVE" ]; then
    echo "    [!!] the distribution references things it does not contain:"
    echo "$RESOLVE" | sed 's/^/         /'
    SMOKE_FAIL=1
else
    echo "    import graph resolves (including deferred imports)"
fi

PIPELINE_MODULES="anonymize burst correlation credstore database dedup email_sender enrich gelf_shipper graylog_fetch http_session ingest lag_logger llm_caller main maintenance merge_hosts model_support ntopng_fetch prompt_builder rules wazuh_import zeek_fetch"

IMPORT_FAIL=0
for m in $PIPELINE_MODULES; do
    if ! (cd "$INSTALL_DIR" && "$PYTHON_BIN" -c "import $m" >/dev/null 2>&1); then
        echo "    [!!] pipeline module '$m' failed to import:"
        (cd "$INSTALL_DIR" && "$PYTHON_BIN" -c "import $m" 2>&1 | tail -2 | sed 's/^/         /')
        IMPORT_FAIL=1
        SMOKE_FAIL=1
    fi
done
[ "$IMPORT_FAIL" -eq 0 ] && echo "    all pipeline modules import (system Python)"

if (cd "$INSTALL_DIR" && "$VENV_DIR/bin/python3" -c "import interface" >/dev/null 2>&1); then
    echo "    interface imports (venv Python)"
else
    echo "    [!!] interface failed to import:"
    (cd "$INSTALL_DIR" && "$VENV_DIR/bin/python3" -c "import interface" 2>&1 | tail -2 | sed 's/^/         /')
    SMOKE_FAIL=1
fi

if [ "$SMOKE_FAIL" -eq 0 ]; then
    echo "[OK] distribution is complete and imports cleanly"
else
    echo
    echo "==============================================="
    echo "  SETUP FAILED"
    echo "==============================================="
    echo
    echo "The checks above found problems that will stop the services from"
    echo "starting. Do not enable them until these are resolved."
    echo
    echo "Everything up to this point — dependencies, venv, state files,"
    echo "unit-file paths — has been done, so it is safe to fix the problem"
    echo "and re-run this script."
    exit 1
fi

# --- First admin user (fresh install only) ------------------------------------
# The web interface needs one admin user before it can be used. Create it
# here, interactively, so the operator never has to run the interface by
# hand. Skipped when the auth file already exists (an update), and when this
# script is not attached to a terminal (the closing message then gives the
# command to run).
AUTH_FILE="$INSTALL_DIR/interface_auth.json"
NEEDS_AUTH=0
if [ ! -f "$AUTH_FILE" ]; then
    if [ -t 0 ] && [ -t 1 ]; then
        echo
        echo "[..] Creating the first web-interface admin user"
        if ! (cd "$INSTALL_DIR" && "$VENV_DIR/bin/python3" interface.py --init-auth \
                --config "$INSTALL_DIR/config.json"); then
            echo "    [!!] first-user setup did not complete"
        fi
    fi
    [ -f "$AUTH_FILE" ] || NEEDS_AUTH=1
fi

# --- Done ----------------------------------------------------------------------
# Next steps are printed LAST so they are what's on screen when this ends.
INSTALLED=0
[ -f /etc/systemd/system/jrsoctriage.service ] && INSTALLED=1

echo
echo "==============================================="
echo "  Setup complete!"
echo "==============================================="
echo
echo "  Install dir : $INSTALL_DIR"
echo "  Pipeline    : $PYTHON_ABS main.py (system Python)"
echo "  Interface   : $VENV_DIR/bin/python3 interface.py (venv)"
echo

if [ "$INSTALLED" -eq 1 ]; then
    # Update of an existing install.
    CHANGED=""
    for unit in jrsoctriage.service jrsoctriage-interface.service; do
        if [ -f "$UNIT_DIR/$unit" ] && [ -f "/etc/systemd/system/$unit" ] \
                && ! cmp -s "$UNIT_DIR/$unit" "/etc/systemd/system/$unit"; then
            CHANGED="$CHANGED $unit"
        fi
    done
    if [ -n "$CHANGED" ]; then
        echo "The installed unit files in /etc/systemd/system differ from the ones"
        echo "written for this version (local edits such as --port also show up here)."
        echo "Compare, and copy only if you want the new version:"
        for unit in $CHANGED; do
            echo "    diff -u /etc/systemd/system/$unit systemd/$unit"
        done
        echo
    fi
    if [ "$NEEDS_AUTH" -eq 1 ]; then
        echo "No web-interface user exists yet. Create one first:"
        echo "    sudo ./venv/bin/python3 interface.py --init-auth"
        echo
    fi
    echo "Next step — restart both services to load this version:"
    echo "    sudo systemctl restart jrsoctriage jrsoctriage-interface"
    echo
else
    # Fresh install.
    STEP=1
    if [ "$NEEDS_AUTH" -eq 1 ]; then
        echo "$STEP. Create the first web-interface admin user (it was not created"
        echo "   because this script was not run from a terminal, or was interrupted):"
        echo "       sudo ./venv/bin/python3 interface.py --init-auth"
        echo
        STEP=$((STEP + 1))
    fi
    echo "$STEP. Install and enable the systemd units written for this install:"
    echo "       sudo cp systemd/jrsoctriage.service systemd/jrsoctriage-interface.service /etc/systemd/system/"
    echo "       sudo systemctl daemon-reload"
    echo "       sudo systemctl enable jrsoctriage-interface jrsoctriage"
    echo
    STEP=$((STEP + 1))
    echo "$STEP. Start the web interface:"
    echo "       sudo systemctl start jrsoctriage-interface"
    echo
    STEP=$((STEP + 1))
    echo "$STEP. Open the interface and configure jrSOCtriage (getting_started.md,"
    echo "   Sections 4-11). On this host: http://127.0.0.1:9090"
    echo "   From another machine, tunnel first, then open the same URL:"
    echo "       ssh -L 9090:127.0.0.1:9090 $(logname 2>/dev/null || echo youruser)@$(hostname)"
    echo "   Log in, fill in the Config tab, and click Save Config."
    echo
    STEP=$((STEP + 1))
    echo "$STEP. Start the pipeline: on the Restart tab, click Restart."
    echo
fi
