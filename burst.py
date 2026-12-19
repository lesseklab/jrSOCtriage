#!/usr/bin/env python3
"""
jrSOCtriage - Burst mode controller (v1.2, qos.burst_mode)

When the pipeline falls behind, burst mode adds extra pool workers whose LLM
calls go to the burst targets (llm_caller.burst_targets: the fallback tier,
or the cloud endpoints themselves when there is no fallback, per Kevin's case
table). Burst workers are added on top of processing.max_workers and are
capped by the targets' max_concurrent.

  Trigger   : the oldest waiting alert has waited the queue-wait threshold
              (qos.burst_max_queue_wait_s, default = the pool's average
              endpoint timeout) AND 2 or more alerts are waiting. "Waiting"
              counts alerts not yet picked up by a worker; dedup runs inside
              the worker, so it includes alerts that will turn out to be
              duplicates. The oldest-wait condition does the real deciding.
  How many  : curve off (default) -> straight to the targets' total
              max_concurrent; curve on -> qos.burst_tiers (multiples of the
              threshold -> worker counts, last tier may be unlimited). Never
              more burst workers than alerts waiting.
  Scale-down: once fewer workers are needed, wait HYSTERESIS_S of
              continuously lower demand, then remove workers (newest first;
              with the curve on, one tier at a time).
  HTTP 429  : a burst call that sees a 429 removes the newest burst worker
              and blocks additions for RATE_LIMIT_COOLDOWN_S.
              Logged as RATE_LIMITED.
  Daily cap : qos.burst_daily_limit burst calls per local day, or unlimited
              (qos.burst_daily_unlimited, the default). Persisted across
              restarts in .burst_state.json next to config.json; resets at
              local midnight. When reached, burst mode stops for the rest of
              the day (BURST_LIMIT_REACHED). Failover calls are never counted
              or limited — only calls a burst worker makes.

Serialization (GIL convoy rule): this adds NO lock to the worker path.
  - Each burst worker counts its own calls in its handle (single writer);
    the controller sums the handles once per tick. With a daily limit, the
    controller hands each worker a share of what is left of today's limit
    (handle.granted, written only by the controller); a worker makes a
    burst call only while calls < granted, otherwise a normal call. The
    shares never add up to more than the limit, so it is exact without a
    lock.
  - 429s are reported by a plain flag write; a signal that lands while the
    controller is resetting it is lost, and the next 429 sets it again.
  - The controller peeks at the queue heads without taking their mutexes,
    so it never joins the workers' line on the queue locks.
  - No new stagger point. A burst worker runs the regular per-alert path,
    so it gets the existing de-phasing (dedup and DB-open entrance jitter,
    processing.dephase_jitter_ms) and the regular get-timeout jitter, the
    same as raising max_workers. A batch of burst workers starting together
    is the same pattern as the pool starting, or an ingest pulse waking
    every worker, which those existing points already cover.
The state file is written by the controller thread only.

Config is read once at startup, like the rest of config.json; changes need
a restart.
"""

import json
import logging
import os
import threading
import time
from datetime import datetime

logger = logging.getLogger("burst")

TICK_S = 1.0
# Scale-down hold (Kevin, 2026-12-13): was 60 s. Adding burst workers is
# near free and instant (190 in one tick in the 1000x LOAC run), so a long
# hold guarded against nothing and left idle burst workers contending for the
# GIL and the queue lock — the highest-CPU minutes (127-151%) had zero LLM
# calls. 10 s still ignores a momentary dip. Retired workers finish the alert
# they are on; nothing is cut off.
HYSTERESIS_S = 10.0
RATE_LIMIT_COOLDOWN_S = 60.0
MIN_WAITING = 2
DEFAULT_DAILY_LIMIT = 100
# (wait_multiplier, workers, unlimited)
DEFAULT_TIERS = [(1.0, 1, False), (2.0, 3, False), (3.0, 10, True)]

# The running controller, if burst mode is on. Module-level so the worker
# path (main.process_alert) can reach it without new plumbing.
_controller = None


class BurstWorkerHandle:
    """One per burst worker. stop: set by the controller to retire it.
    calls: incremented only by its own worker (single writer). granted:
    how many calls it may have made in total, written only by the
    controller (unlimited = infinity). done: set by the worker when its
    thread exits. offset: controller-only bookkeeping for the midnight
    reset."""
    __slots__ = ("stop", "calls", "granted", "done", "offset")

    def __init__(self):
        self.stop = threading.Event()
        self.calls = 0
        self.granted = 0
        self.done = False
        self.offset = 0

    def may_call(self):
        """Worker side: True = route this call to the burst targets. Reads
        only; the caller then does calls += 1."""
        return self.calls < self.granted and not limit_reached()


def limit_reached():
    """Read by a burst worker before its LLM call: True = make a normal call
    instead (daily limit reached, or burst mode not running). Lock-free."""
    c = _controller
    return c is None or c.limit_hit


def note_rate_limited():
    """Called by a burst worker whose call saw HTTP 429. Plain flag write."""
    c = _controller
    if c is not None:
        c.rate_limited_flag = True


def compute_capacity(config):
    """
    Burst room from config alone: the burst targets, why they were chosen,
    whether they share the regular pool, and how many burst workers fit.

    Module-level (v1.2 session fix, 2026-12-15) so main.run() can size the
    HTTP connection pools to max_workers + burst capacity BEFORE any worker
    starts; BurstController is built later, after the pool. Both use this
    one function, so the pool size and the controller can never disagree.
    Pure: reads config, touches no state, takes no lock.
    """
    from llm_caller import burst_targets, endpoint_max_concurrent, normal_pool

    targets, reason = burst_targets(config)
    # Room for burst workers = the targets' max_concurrent. When the
    # targets also take normal traffic (cloud primary with no fallback,
    # cloud rotation), the regular workers already hold up to
    # max_workers of those slots, so only the rest is burst room;
    # otherwise burst workers past it would just queue on the endpoint
    # semaphore.
    target_slots = sum(endpoint_max_concurrent(t) for t in targets)
    pool_names = {e.get("name") for e in normal_pool(config)}
    shares_pool = any(t.get("name") in pool_names for t in targets)
    try:
        max_workers = max(1, int((config.get("processing") or {}).get("max_workers", 1)))
    except (TypeError, ValueError):
        max_workers = 1
    capacity = max(0, target_slots - max_workers) if shares_pool else target_slots
    if targets and capacity == 0:
        reason += (f"; no room: max_concurrent {target_slots} is all taken "
                   f"by {max_workers} regular worker(s) — raise max_concurrent")
        targets = []
    return {"targets": targets, "reason": reason, "shares_pool": shares_pool,
            "capacity": capacity}


def _parse_tiers(raw):
    """qos.burst_tiers -> [(mult, workers, unlimited)] or None if invalid."""
    if not isinstance(raw, list) or len(raw) != 3:
        return None
    out = []
    for i, t in enumerate(raw):
        if not isinstance(t, dict):
            return None
        try:
            m = float(t.get("wait_multiplier"))
        except (TypeError, ValueError):
            return None
        unl = (i == 2 and t.get("unlimited") is True)
        try:
            w = int(t.get("workers", 1))
        except (TypeError, ValueError):
            if not unl:
                return None
            w = 1
        if m < 1 or (w < 1 and not unl):
            return None
        out.append((m, w, unl))
    if not (out[0][0] < out[1][0] < out[2][0]):
        return None
    return out


class BurstController:
    def __init__(self, config, state_path, queue_stats, add_worker,
                 retire_worker, release_permit, try_take_permit):
        """
        queue_stats()      -> (oldest_wait_s, waiting_count)
        add_worker()       -> BurstWorkerHandle (starts one burst worker)
        retire_worker(h)   -> tells that burst worker to stop after its
                              current alert (h.stop.set())
        release_permit()   -> adds one in-flight permit (inflight_sem)
        try_take_permit()  -> non-blocking take of one permit; True if taken
        """
        from llm_caller import pool_average_timeout

        qos = config.get("qos") or {}
        if not isinstance(qos, dict):
            qos = {}
        self.enabled = qos.get("burst_mode") is True
        self.state_path = state_path
        self._queue_stats = queue_stats
        self._add_worker = add_worker
        self._retire_worker = retire_worker
        self._release_permit = release_permit
        self._try_take_permit = try_take_permit

        cap = compute_capacity(config)
        self.targets = cap["targets"]
        self.target_reason = cap["reason"]
        self.shares_pool = cap["shares_pool"]
        self.capacity = cap["capacity"]

        raw_thr = qos.get("burst_max_queue_wait_s")
        self.threshold_source = "set"
        try:
            thr = int(raw_thr) if raw_thr is not None else None
        except (TypeError, ValueError):
            thr = None
        if thr is None or thr < 1:
            if raw_thr is not None:
                logger.warning(f"[BURST] qos.burst_max_queue_wait_s={raw_thr!r} is invalid; "
                               f"using the pool average timeout")
            thr = pool_average_timeout(config)
            self.threshold_source = "pool average timeout"
        self.threshold = thr

        self.unlimited = qos.get("burst_daily_unlimited", True) is not False
        try:
            self.daily_limit = int(qos.get("burst_daily_limit", DEFAULT_DAILY_LIMIT))
        except (TypeError, ValueError):
            self.daily_limit = 0
        if not self.unlimited and self.daily_limit < 1:
            logger.warning(f"[BURST] qos.burst_daily_limit={qos.get('burst_daily_limit')!r} "
                           f"is invalid; using {DEFAULT_DAILY_LIMIT}")
            self.daily_limit = DEFAULT_DAILY_LIMIT

        self.curve = qos.get("burst_curve") is True
        tiers = _parse_tiers(qos.get("burst_tiers"))
        if self.curve and tiers is None:
            logger.warning("[BURST] qos.burst_tiers is invalid; using the default "
                           "tiers (1x -> 1, 2x -> 3, 3x -> unlimited)")
        self.tiers = tiers or DEFAULT_TIERS

        # Read by workers, written by the controller (plain attributes, no lock)
        self.limit_hit = False
        self.rate_limited_flag = False

        # Controller-thread-only state
        self._day = self._today()
        self._base = 0                     # today's calls not held in a live handle
        self._handles = []                 # every handle with calls to count today
        self._saved_count = None
        self._load_state()
        self._workers = []                 # active handles, oldest first
        self._permit_debt = 0
        self._lower_since = None
        self._no_add_until = 0.0
        self._limit_logged = False
        self._thread = None
        self._stop = threading.Event()

    # ---- daily count ------------------------------------------------------

    @staticmethod
    def _today():
        return datetime.now().date().isoformat()   # local midnight reset

    def _load_state(self):
        try:
            with open(self.state_path) as f:
                st = json.load(f)
            if st.get("date") == self._day:
                self._base = max(0, int(st.get("count", 0)))
                self._saved_count = self._base
        except FileNotFoundError:
            pass
        except Exception as e:
            logger.warning(f"[BURST] could not read {self.state_path}: {e}; "
                           f"daily count starts at 0")

    def calls_today(self):
        """Sum of today's burst calls. Folds finished workers into the base so
        the handle list doesn't grow."""
        live = []
        total = self._base
        for h in self._handles:
            n = h.calls - h.offset
            if h.done:
                self._base += n
            else:
                live.append(h)
            total += n
        self._handles = live
        return total

    def _save_state(self, count):
        if count == self._saved_count:
            return
        tmp = self.state_path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump({"date": self._day, "count": count}, f)
            os.replace(tmp, self.state_path)
            self._saved_count = count
        except Exception as e:
            logger.warning(f"[BURST] could not save {self.state_path}: {e}")

    def _roll_day(self):
        today = self._today()
        if today != self._day:
            self._day = today
            self._base = 0
            for h in self._handles:
                h.offset = h.calls
            self._saved_count = None
            self._limit_logged = False
            self.limit_hit = False
            logger.info("[BURST] new day: daily burst-call count reset to 0")

    def status(self):
        count = self.calls_today()
        return {
            "workers": len(self._workers),
            "capacity": self.capacity,
            "calls_today": count,
            "daily_limit": None if self.unlimited else self.daily_limit,
            "limit_reached": self._limit_logged,
        }

    # ---- decisions --------------------------------------------------------

    def _desired(self, oldest_wait, waiting):
        if waiting < MIN_WAITING or oldest_wait < self.threshold:
            return 0
        if self.curve:
            ratio = oldest_wait / self.threshold
            n = 0
            for mult, workers, unl in self.tiers:
                if ratio >= mult:
                    n = self.capacity if unl else workers
        else:
            n = self.capacity
        n = min(n, self.capacity, waiting)
        if not self.unlimited:
            # Never more burst workers than burst calls left today: a worker
            # with no share left would make normal calls and queue on the
            # primary like an extra regular worker.
            n = min(n, max(0, self.daily_limit - self.calls_today()))
        return max(0, n)

    def _step_down(self, cur, desired):
        if not self.curve:
            return desired
        levels = sorted({self.capacity if unl else min(w, self.capacity)
                         for _m, w, unl in self.tiers})
        lower = [lv for lv in levels if lv < cur]
        return max(desired, lower[-1] if lower else 0)

    def _add(self, n):
        for _ in range(n):
            self._release_permit()          # room for one more alert in flight
            h = self._add_worker()
            self._workers.append(h)
            self._handles.append(h)
        self._grant(self.calls_today())

    def _grant(self, count):
        """Share out what is left of today's limit across the active burst
        workers (controller thread only). Unlimited -> infinity."""
        if self.unlimited:
            for h in self._workers:
                h.granted = float("inf")
            return
        n = len(self._workers)
        if not n:
            return
        base, extra = divmod(max(0, self.daily_limit - count), n)
        for i, h in enumerate(self._workers):
            h.granted = h.calls + base + (1 if i < extra else 0)

    def _remove(self, n):
        for _ in range(min(n, len(self._workers))):
            self._retire_worker(self._workers.pop())   # newest first
            self._permit_debt += 1
        self._reclaim_permits()

    def _reclaim_permits(self):
        while self._permit_debt > 0 and self._try_take_permit():
            self._permit_debt -= 1

    def _target_names(self):
        return ", ".join(t.get("name", "?") for t in self.targets)

    def tick(self, now=None):
        now = time.time() if now is None else now
        self._roll_day()
        self._reclaim_permits()
        oldest_wait, waiting = self._queue_stats()
        cur = len(self._workers)

        rl = self.rate_limited_flag
        if rl:
            self.rate_limited_flag = False
            self._no_add_until = now + RATE_LIMIT_COOLDOWN_S
            if cur:
                self._remove(1)
                cur = len(self._workers)
            logger.warning(
                f"[BURST] RATE_LIMITED: HTTP 429 from a burst target — "
                f"removed the newest burst worker ({cur} left); no additions "
                f"for {RATE_LIMIT_COOLDOWN_S:.0f}s")

        count = self.calls_today()
        if not self.unlimited and count >= self.daily_limit:
            self.limit_hit = True
            if not self._limit_logged:
                self._limit_logged = True
                logger.warning(
                    f"[BURST] BURST_LIMIT_REACHED: {self.daily_limit} burst calls "
                    f"today — burst mode off until midnight; failover keeps working")
            if cur:
                self._remove(cur)
                logger.info(f"[BURST] stop: -{cur} burst worker(s) (daily limit)")
            self._save_state(count)
            return

        desired = self._desired(oldest_wait, waiting)
        if desired > cur:
            self._lower_since = None
            if now >= self._no_add_until:
                self._add(desired - cur)
                logger.info(
                    f"[BURST] {'start' if cur == 0 else 'up'}: +{desired - cur} -> "
                    f"{desired} burst worker(s) on {self._target_names()} | "
                    f"oldest_wait={oldest_wait:.1f}s threshold={self.threshold}s "
                    f"waiting={waiting}")
        elif desired < cur:
            if self._lower_since is None:
                self._lower_since = now
            elif now - self._lower_since >= HYSTERESIS_S:
                new = self._step_down(cur, desired)
                self._remove(cur - new)
                logger.info(
                    f"[BURST] {'stop' if new == 0 else 'down'}: -{cur - new} -> "
                    f"{new} burst worker(s) | oldest_wait={oldest_wait:.1f}s "
                    f"waiting={waiting}")
                self._lower_since = now if new > desired else None
        else:
            self._lower_since = None
        self._grant(self.calls_today())
        self._save_state(count)

    # ---- thread -----------------------------------------------------------

    def describe(self):
        if not self.targets:
            return f"on, but nowhere to add workers: {self.target_reason}"
        caps = ", ".join(f"{t.get('name', '?')}" for t in self.targets)
        curve = ("curve " + " / ".join(
            f"{m:g}x->{'unlimited' if u else w}" for m, w, u in self.tiers)
            if self.curve else "curve off (straight to the limit)")
        used = self.calls_today()
        limit = "unlimited" if self.unlimited else f"{self.daily_limit}/day (used today: {used})"
        return (f"on | targets: {caps} = {self.target_reason}, up to {self.capacity} "
                f"worker(s) | starts when the oldest waiting alert has waited "
                f"{self.threshold}s ({self.threshold_source}) with {MIN_WAITING}+ "
                f"waiting | {curve} | daily limit {limit}")

    def start(self):
        global _controller
        if not self.enabled:
            logger.info("[BURST] off")
            return False
        if not self.targets or not self.threshold:
            logger.warning(f"[BURST] {self.describe()}")
            return False
        logger.info(f"[BURST] {self.describe()}")
        _controller = self
        self._thread = threading.Thread(target=self._run, name="jrsoc-burst",
                                        daemon=True)
        self._thread.start()
        return True

    def _run(self):
        while not self._stop.wait(TICK_S):
            try:
                self.tick()
            except Exception as e:
                logger.error(f"[BURST] controller error: {e}", exc_info=True)

    def stop(self):
        global _controller
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        _controller = None
        n = len(self._workers)
        if n:
            self._remove(n)
        self._save_state(self.calls_today())
