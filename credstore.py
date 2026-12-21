"""
credstore.py - encrypted credential store for jrSOCtriage (v1.2 keystore).

Design: v1.2-credential-storage.md (review 2026-12-20). In short:

  - One encrypted file per secret in STORE_DIR, made with systemd's own
    tool: `systemd-creds encrypt --with-key=host`. The host key lives at
    /var/lib/systemd/credential.secret (root-only, inside the guest
    filesystem, so it moves with a whole-VM move). No crypto code of ours
    and no extra Python package.
  - Both services run as root and call this one module. No
    LoadCredentialEncrypted= lines in the unit files.
  - The name is built into each encrypted file (--name=) and must match on
    decrypt, so a store file is never renamed. Names are generated once
    (type or source name plus a short random suffix, e.g. OpenAI-3f9a) and
    never worked out again from a title or a config path.
  - Every write: encrypt to a temporary file in STORE_DIR, decrypt it and
    verify the bytes, chmod 600, fsync, rename over the final name, fsync
    the directory. A crash at any point leaves the previous state.
  - One cross-process lock file (flock) for every writer of config.json or
    the store. The holder writes who it is into the lock file, so a writer
    that finds it busy can say who holds it.

Secrets are passed to systemd-creds on stdin and read back from stdout -
never in argv (every user can read argv in ps) and never logged.

Stage 2b (this version): config.json holds {"credstore": "<name>"} in place
of a secret that lives in the store. The pipeline resolves those references
once, at startup (ingest.load_config -> resolve_config), so the running
process holds the keys exactly as it did before the store existed and no
read site changes. The interface converts fields both ways, rotates in
place, and cleans up store files nothing references.

Free-threading: no shared mutable module state. Each call opens its own
file descriptors; flock locks belong to the open file description, so two
threads in one process exclude each other the same way two processes do.
"""

import fcntl
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from datetime import datetime

STORE_DIR = "/var/lib/jrsoctriage/credstore"
LOCK_PATH = "/var/lib/jrsoctriage/credstore.lock"
HOST_KEY_PATH = "/var/lib/systemd/credential.secret"
SUFFIX = ".cred"
_TMP_PREFIX = ".tmp-"
_MIN_SYSTEMD = 250
_TIMEOUT_S = 30

# Generated names only ever look like <Base>-<4 hex>; anything else is refused
# before it gets near a path or an argv.
_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9]{0,31}-[0-9a-f]{4}")
_BASE_RE = re.compile(r"[A-Za-z][A-Za-z0-9]{0,31}")

# Secret fields in config.json and the base name each one's store file gets.
# Only the secret field is stored; usernames stay in config.json (Kevin,
# 2026-12-20). LLM endpoints are listed separately: only the cloud types
# carry a key (Ollama and llama.cpp have a URL).
SECRET_FIELDS = (
    (("wazuh_api", "password"), "WazuhAPI"),
    (("sources", "graylog", "auth", "password"), "Graylog"),
    (("sources", "ntopng", "auth", "password"), "ntopng"),
    (("enrichment", "abuseipdb", "api_key"), "AbuseIPDB"),
    (("enrichment", "greynoise", "api_key"), "GreyNoise"),
    (("enrichment", "virustotal", "api_key"), "VirusTotal"),
    (("enrichment", "otx", "api_key"), "OTX"),
    (("email", "password"), "Email"),
)
CLOUD_ENDPOINT_TYPES = {"openai": "OpenAI", "anthropic": "Anthropic", "gemini": "Gemini"}


class CredstoreError(Exception):
    """A store operation failed. The message never contains a secret."""


class StoreBusy(CredstoreError):
    """The store lock is held by another writer. .holder is what it wrote."""

    def __init__(self, holder):
        self.holder = holder or {}
        super().__init__("busy: " + describe_holder(self.holder))


# ---------------------------------------------------------------------------
# systemd-creds
# ---------------------------------------------------------------------------

def _creds_bin():
    return shutil.which("systemd-creds") or "/usr/bin/systemd-creds"


def _run(args, stdin_bytes=None):
    try:
        return subprocess.run([_creds_bin()] + args, input=stdin_bytes,
                              capture_output=True, timeout=_TIMEOUT_S)
    except FileNotFoundError:
        raise CredstoreError("systemd-creds is not installed")
    except subprocess.TimeoutExpired:
        raise CredstoreError(f"systemd-creds {args[0]} did not finish within {_TIMEOUT_S} s")


def _err_text(result):
    # systemd-creds reports on stderr; it never echoes the plaintext, but keep
    # the message short in any case.
    text = (result.stderr or b"").decode("utf-8", "replace").strip()
    return text.splitlines()[-1][:300] if text else f"exit status {result.returncode}"


def available():
    """(True, version_line) when systemd-creds is present and new enough,
    else (False, reason)."""
    try:
        r = _run(["--version"])
    except CredstoreError as e:
        return False, str(e)
    first = (r.stdout or b"").decode("utf-8", "replace").splitlines()[:1]
    line = first[0].strip() if first else ""
    m = re.match(r"systemd (\d+)", line)
    if r.returncode != 0 or not m:
        return False, "could not read the systemd version"
    if int(m.group(1)) < _MIN_SYSTEMD:
        return False, f"{line} is older than systemd {_MIN_SYSTEMD}"
    return True, line


def ensure_ready():
    """Create the store directory (root, 700) and make sure the systemd host
    key exists. Called by the interface before it encrypts; the pipeline only
    decrypts and never needs this (Kevin, 2026-12-20)."""
    for d in (os.path.dirname(STORE_DIR), STORE_DIR):
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
    if not os.path.exists(HOST_KEY_PATH):
        r = _run(["setup"])
        if r.returncode != 0:
            raise CredstoreError("systemd-creds setup failed: " + _err_text(r))


# ---------------------------------------------------------------------------
# Names and paths
# ---------------------------------------------------------------------------

def _check_name(name):
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        raise CredstoreError(f"invalid credential name {name!r}")
    return name


def path_for(name):
    return os.path.join(STORE_DIR, _check_name(name) + SUFFIX)


def new_name(base):
    """A fresh, unused name: <base>-<4 random hex>, e.g. OpenAI-3f9a.
    Call it while holding the store lock so two writers can't pick the
    same name."""
    if not isinstance(base, str) or not _BASE_RE.fullmatch(base):
        raise CredstoreError(f"invalid credential base name {base!r}")
    for _ in range(1000):
        name = f"{base}-{secrets.token_hex(2)}"
        if not os.path.exists(os.path.join(STORE_DIR, name + SUFFIX)):
            return name
    raise CredstoreError(f"no free name left for {base}")


def list_names():
    """Names of the committed store files (temporary files excluded)."""
    try:
        entries = os.listdir(STORE_DIR)
    except FileNotFoundError:
        return []
    out = []
    for f in entries:
        if f.endswith(SUFFIX) and not f.startswith(_TMP_PREFIX):
            n = f[:-len(SUFFIX)]
            if _NAME_RE.fullmatch(n):
                out.append(n)
    return sorted(out)


# ---------------------------------------------------------------------------
# Encrypt / decrypt
# ---------------------------------------------------------------------------

def _decrypt_path(path, name):
    r = _run(["decrypt", "--newline=no", f"--name={name}", path, "-"])
    if r.returncode != 0:
        raise CredstoreError(f"decrypt of {name} failed: " + _err_text(r))
    try:
        return r.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise CredstoreError(f"decrypt of {name} returned data that is not text")


def _fsync_path(path, directory=False):
    fd = os.open(path, os.O_RDONLY | (os.O_DIRECTORY if directory else 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_credential(name):
    """Decrypt one store file. Raises CredstoreError (never with the value)."""
    return _decrypt_path(path_for(name), name)


def write_credential(name, value):
    """Encrypt value into the store file for name, replacing any existing file
    of that name atomically. Order: encrypt to a temporary file (with the final
    name embedded), decrypt it and verify, chmod 600, fsync, rename, fsync the
    directory. Call it while holding the store lock."""
    final = path_for(name)
    if not isinstance(value, str) or value == "":
        raise CredstoreError(f"refusing to store an empty value for {name}")
    tmp = os.path.join(STORE_DIR, f"{_TMP_PREFIX}{name}-{secrets.token_hex(4)}{SUFFIX}")
    try:
        r = _run(["encrypt", "--with-key=host", f"--name={name}", "-", tmp],
                 stdin_bytes=value.encode("utf-8"))
        if r.returncode != 0:
            raise CredstoreError(f"encrypt of {name} failed: " + _err_text(r))
        if _decrypt_path(tmp, name) != value:
            raise CredstoreError(f"verify of {name} failed: decrypted value does not match")
        os.chmod(tmp, 0o600)
        _fsync_path(tmp)
        os.replace(tmp, final)
        tmp = None
        _fsync_path(STORE_DIR, directory=True)
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass


def delete_credential(name):
    """Delete one store file (after config.json no longer references it).
    Call it while holding the store lock. Missing file is not an error."""
    try:
        os.unlink(path_for(name))
    except FileNotFoundError:
        return False
    _fsync_path(STORE_DIR, directory=True)
    return True


# ---------------------------------------------------------------------------
# Lock
# ---------------------------------------------------------------------------

def make_holder(host, user, operation):
    return {"host": str(host)[:100], "user": str(user)[:100],
            "operation": str(operation)[:100], "pid": os.getpid(),
            "since": datetime.now().strftime("%H:%M:%S")}


def describe_holder(h):
    if not h:
        return "another writer (no details recorded)"
    who = f"{h.get('user', '?')}@{h.get('host', '?')}"
    return f"{who}, {h.get('operation', '?')}, since {h.get('since', '?')} (pid {h.get('pid', '?')})"


def _read_holder():
    try:
        with open(LOCK_PATH) as f:
            text = f.read()
        return json.loads(text) if text.strip() else {}
    except (OSError, ValueError):
        return {}


class store_lock:
    """Cross-process lock for every writer of config.json or the store.

        with store_lock(make_holder("via interface", user, "test export"), wait_s=5):
            ...

    wait_s=None waits as long as it takes (the SSH command). On timeout it
    raises StoreBusy with the holder's details. The kernel releases the lock
    when the holder's process exits, so leftover details after a crash are
    never shown as a live holder."""

    def __init__(self, holder, wait_s=5):
        self.holder = holder
        self.wait_s = wait_s
        self.fd = None

    def __enter__(self):
        os.makedirs(os.path.dirname(LOCK_PATH), mode=0o700, exist_ok=True)
        fd = os.open(LOCK_PATH, os.O_RDWR | os.O_CREAT, 0o600)
        deadline = None if self.wait_s is None else time.monotonic() + self.wait_s
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if deadline is not None and time.monotonic() >= deadline:
                    holder = _read_holder()
                    os.close(fd)
                    raise StoreBusy(holder)
                time.sleep(0.2)
        try:
            os.ftruncate(fd, 0)
            os.pwrite(fd, json.dumps(self.holder).encode("utf-8"), 0)
        except OSError:
            pass  # the details are a courtesy; the lock itself is held
        self.fd = fd
        return self

    def __exit__(self, *exc):
        try:
            os.ftruncate(self.fd, 0)
        except OSError:
            pass
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)
        self.fd = None
        return False


# ---------------------------------------------------------------------------
# Secret fields in a config
# ---------------------------------------------------------------------------

def get_path(cfg, keys):
    """cfg[k1][k2]... or None if any level is missing or not a dict."""
    cur = cfg
    for k in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


def iter_secret_fields(cfg):
    """Yield (key, label, base_name, value) for every secret field in a
    config dict that holds a non-empty string. key identifies the field for
    the interface's per-field buttons ('email.password', 'llm.endpoints[1]');
    label names it for people, never the value ('email.password',
    'llm.endpoints[1] gpt-4o-mini api_key')."""
    for keys, base in SECRET_FIELDS:
        v = get_path(cfg, keys)
        if isinstance(v, str) and v:
            k = ".".join(keys)
            yield k, k, base, v
    endpoints = get_path(cfg, ("llm", "endpoints"))
    if isinstance(endpoints, list):
        for i, ep in enumerate(endpoints):
            if not isinstance(ep, dict):
                continue
            base = CLOUD_ENDPOINT_TYPES.get(str(ep.get("type", "")).lower())
            v = ep.get("api_key")
            if base and isinstance(v, str) and v:
                name = str(ep.get("name") or "")[:60]
                yield (f"llm.endpoints[{i}]",
                       f"llm.endpoints[{i}] {name} api_key".replace("  ", " "), base, v)


# ---------------------------------------------------------------------------
# References in config.json (stage 2b)
# ---------------------------------------------------------------------------

STATUS_PATH = "/var/lib/jrsoctriage/credential-status.json"


def make_ref(name):
    return {"credstore": _check_name(name)}


def ref_name(value):
    """The store name if value is a valid {"credstore": name} reference,
    else None."""
    if isinstance(value, dict) and len(value) == 1:
        n = value.get("credstore")
        if isinstance(n, str) and _NAME_RE.fullmatch(n):
            return n
    return None


def iter_secret_slots(cfg):
    """Like iter_secret_fields, but yields every secret field that holds
    anything - a plaintext string or a store reference - as
    (key, label, base_name, raw_value)."""
    for keys, base in SECRET_FIELDS:
        v = get_path(cfg, keys)
        if (isinstance(v, str) and v) or ref_name(v):
            k = ".".join(keys)
            yield k, k, base, v
    endpoints = get_path(cfg, ("llm", "endpoints"))
    if isinstance(endpoints, list):
        for i, ep in enumerate(endpoints):
            if not isinstance(ep, dict):
                continue
            base = CLOUD_ENDPOINT_TYPES.get(str(ep.get("type", "")).lower())
            v = ep.get("api_key")
            if base and ((isinstance(v, str) and v) or ref_name(v)):
                name = str(ep.get("name") or "")[:60]
                yield (f"llm.endpoints[{i}]",
                       f"llm.endpoints[{i}] {name} api_key".replace("  ", " "), base, v)


def referenced_names(cfg):
    """Every store name config.json references (secret fields only)."""
    return {ref_name(v) for _k, _l, _b, v in iter_secret_slots(cfg) if ref_name(v)}


def _enabled(d, default):
    return isinstance(d, dict) and bool(d.get("enabled", default))


def _field_in_use(cfg, key):
    """Is the feature that uses this secret switched on? Only those are
    decrypted at startup (Kevin, 2026-12-20). Defaults match the code that
    reads each section."""
    if key.startswith("llm.endpoints["):
        i = int(key[len("llm.endpoints["):-1])
        llm = cfg.get("llm") if isinstance(cfg.get("llm"), dict) else {}
        eps = llm.get("endpoints") if isinstance(llm.get("endpoints"), list) else []
        ep = eps[i] if i < len(eps) else None
        return bool(llm.get("enabled", False)) and isinstance(ep, dict) and bool(ep.get("enabled", True))
    if key == "wazuh_api.password":
        return False          # used only by the interface's Wazuh import, never by the pipeline
    if key == "email.password":
        return _enabled(cfg.get("email"), False)
    if key.startswith("sources."):
        return _enabled(get_path(cfg, tuple(key.split(".")[:2])), False)
    if key.startswith("enrichment."):
        return _enabled(get_path(cfg, tuple(key.split(".")[:2])), False)
    return False


def resolve_config(cfg):
    """Replace every store reference in cfg (in place) with its decrypted
    value, for features that are switched on; references for features that
    are off become "" without being decrypted. Called once at startup by
    ingest.load_config. Returns a dict:

        {"problems": [{"field", "name", "error", "action"}...],
         "key_failures": [endpoint names disabled because their key failed],
         "resolved": n}

    A key that won't decrypt never stops the pipeline (Kevin: no credential
    is fatal): an LLM endpoint is disabled in memory until restart; any other
    feature gets "" and degrades the way it does today with no key."""
    out = {"problems": [], "key_failures": [], "resolved": 0}
    if not isinstance(cfg, dict):
        return out
    eps = get_path(cfg, ("llm", "endpoints"))
    for key, label, _base, raw in list(iter_secret_slots(cfg)):
        name = ref_name(raw)
        if not name:
            continue
        if key.startswith("llm.endpoints["):
            ep = eps[int(key[len("llm.endpoints["):-1])]
            setter = lambda v, ep=ep: ep.__setitem__("api_key", v)
        else:
            keys = key.split(".")
            parent = get_path(cfg, tuple(keys[:-1]))
            setter = lambda v, parent=parent, k=keys[-1]: parent.__setitem__(k, v)
        if not _field_in_use(cfg, key):
            setter("")
            continue
        try:
            setter(read_credential(name))
            out["resolved"] += 1
        except CredstoreError as e:
            setter("")
            if key.startswith("llm.endpoints["):
                ep["enabled"] = False
                out["key_failures"].append(str(ep.get("name") or key))
                action = "endpoint disabled until restart"
            else:
                action = "feature runs without this credential"
            out["problems"].append({"field": label, "name": name, "error": str(e)[:300], "action": action})
    return out


def write_status(result, source="pipeline"):
    """Write the startup credential status for the interface's popup:
    atomically, root-only. Never contains a secret."""
    doc = {"time": datetime.now().isoformat(timespec="seconds"), "source": source,
           "resolved": result.get("resolved", 0), "problems": result.get("problems", []),
           "key_failures": result.get("key_failures", [])}
    d = os.path.dirname(STATUS_PATH)
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = f"{STATUS_PATH}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(doc, indent=1).encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, STATUS_PATH)


def read_status():
    try:
        with open(STATUS_PATH) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None
