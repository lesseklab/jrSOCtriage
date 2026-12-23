#!/usr/bin/env python3
"""
jrSOCtriage - Shared HTTP sessions (v1.2)

One requests.Session per named client ("llm", "enrich", "graylog"), each
holding a pool of keep-alive connections per target host, sized to

    T = processing.max_workers + burst capacity

WHY (2026-12-15, Kevin decided): a bare requests.get()/post() builds a new
Session and connection pool, then does DNS, TCP and (for HTTPS) a TLS
handshake, and throws all of it away - on every call. Graylog was fixed for
exactly this on 2026-06-11 (ablation-confirmed, ~24 ms CPU per shipped
alert); the LLM call and the enrichment lookups never were. In the
2026-12-15 500x LOAC run, memory kept per LLM call scaled with the number
of new connections per alert (sudo ~20-40 KB, SSH ~100-130 KB, registry
with VirusTotal + OTX ~0.45-0.5 MB) and grew without bound under sustained
registry load. The retained state lives inside requests / urllib3 / OpenSSL
/ the allocator, not in our data, so the only fix in our code is to stop
creating the connections.

WHY T: no target can see more than T callers at once, because there are
only T worker threads (regular + burst). Sizing the pool to T means a
worker never finds the pool full; the hard-coded 64 this replaces was a
guess that predates burst (2026-06-11 also showed what an undersized pool
does: ntopng's default 10 under 40 workers opened, used once and discarded
connections 11..40 - "Connection pool is full, discarding connection").

The pool is non-blocking (pool_block=False, requests' default). If it is
ever full - a non-worker thread calling at the peak - that one call opens a
throwaway connection instead of waiting, so the pool never adds a wait on
the per-alert path. Any "Connection pool is full" warning in the journal
means T was computed wrong.

SERIALIZATION (every per-alert-path change is audited for this):
  - Session creation: double-checked under _create_lock, taken once per
    name at first use and never again on the hot path (the graylog_fetch
    pattern since 2026-06-11).
  - Per call, inside the libraries: urllib3 takes its pool lock to hand
    out and take back a connection (held for the handoff only, never
    across I/O), and requests' cookie jar takes its lock when it stores
    response cookies. Graylog has run this way since June on GIL and
    3.14t. These replace per-call Session/pool construction, DNS, TCP and
    TLS work, which is far more expensive than the handoff.
  - Nothing here sleeps, retries or waits.

FREE-THREADING: _pool_size is written once by configure() at start-up,
before any worker thread exists, and only read afterwards. _sessions is
read without a lock on the fast path - a dict lookup is safe on both
builds (3.14t dicts carry their own per-object lock); every write happens
under _create_lock. No reliance on the GIL.
"""

import logging
import threading

import requests
from requests.adapters import HTTPAdapter

logger = logging.getLogger("jrsoctriage")

# requests' own default pool size. Used only when configure() has not run -
# the standalone CLI test modes (python3 graylog_fetch.py etc.), never the
# pipeline, which configures before any HTTP call.
_DEFAULT_POOL_SIZE = 10

# How many target hosts one Session keeps a pool for (urllib3 PoolManager
# capacity). More than any one client talks to - enrich has 7 sources,
# llm has one host per configured endpoint - so a host's pool is never
# evicted (eviction closes its connections, which is the churn this module
# exists to stop). Pools are created lazily, so unused slots cost nothing.
_HOST_POOLS = 16

_pool_size = None
_sessions = {}
_create_lock = threading.Lock()


def compute_pool_size(config):
    """
    T = processing.max_workers + burst capacity (0 when burst is off).

    Burst capacity comes from burst.compute_capacity - the same function
    BurstController uses - so the two can never disagree. An invalid
    max_workers counts as 1 here; main.run() validates it and exits on its
    own, so this never has to.
    """
    try:
        max_workers = max(1, int((config.get("processing") or {}).get("max_workers", 1)))
    except (TypeError, ValueError):
        max_workers = 1
    burst_room = 0
    qos = config.get("qos") or {}
    if isinstance(qos, dict) and qos.get("burst_mode") is True:
        try:
            from burst import compute_capacity
            burst_room = compute_capacity(config)["capacity"]
        except Exception as e:
            # Sizing must never stop start-up. Fall back to regular workers
            # only and say so: burst calls past max_workers would then open
            # throwaway connections, which is visible in the journal.
            logger.warning(f"HTTP pool sizing: burst capacity unavailable ({e}); "
                           f"sizing pools to max_workers={max_workers}")
            burst_room = 0
    corr = 0
    if (config.get("jrsoc_correlation") or {}).get("enabled") is True:
        try:
            # Calls correlation can have in flight at once: its worker room,
            # but never more than the endpoints it may use will take.
            from correlation import worker_room
            from llm_caller import endpoint_max_concurrent, get_correlation_endpoints, get_endpoints
            corr = min(worker_room(config)[0], sum(
                endpoint_max_concurrent(e) for e in get_correlation_endpoints(config) + get_endpoints(config)))
        except Exception as e:
            logger.warning(f"HTTP pool sizing: correlation workers unavailable ({e})")
    return max_workers + burst_room + corr


def configure(pool_size):
    """
    Set T. Call once from main.run() at start-up, before the LLM warmup and
    before any worker thread starts. Sessions built before this (none in the
    normal start-up order) are dropped so they are rebuilt at the new size;
    they are not closed, because nothing may assume no one holds one.
    """
    global _pool_size
    try:
        size = max(1, int(pool_size))
    except (TypeError, ValueError):
        size = _DEFAULT_POOL_SIZE
    with _create_lock:
        _pool_size = size
        if _sessions:
            _sessions.clear()
    logger.info(f"HTTP pools       : {size} connection(s) per target host "
                f"(max_workers + burst capacity)")


def pool_size():
    """T, or requests' default before configure() has run."""
    size = _pool_size
    return size if size is not None else _DEFAULT_POOL_SIZE


def make_session():
    """
    A new Session with T-sized pools, not shared through this module. For
    clients that must own their Session - ntopng's carries its login
    cookie on the client object.
    """
    s = requests.Session()
    adapter = HTTPAdapter(pool_connections=_HOST_POOLS, pool_maxsize=pool_size())
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    return s


def get_session(name):
    """
    The shared Session for `name`, built on first use. Fast path is one
    unlocked dict lookup; the lock is taken only to build it.
    """
    s = _sessions.get(name)
    if s is not None:
        return s
    with _create_lock:
        s = _sessions.get(name)
        if s is None:
            s = make_session()
            _sessions[name] = s
    return s
