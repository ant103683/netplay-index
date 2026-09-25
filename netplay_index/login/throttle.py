"""Per-IP throttling for administrator login attempts.

This replaces a fixed ``time.sleep`` inside the login handler. That delay was a
weak control and a liability at the same time: it slowed one connection but not
ten, and because it ran on Tornado's single-threaded IOLoop it blocked the
*entire* lobby for a second per attempt. A handful of concurrent login posts
could therefore stall the index for every player.

Counting failures per client IP is both a real limit and non-blocking. State
lives in memory on purpose -- the console has a handful of operators, and
losing the counters on restart is harmless, whereas persisting them would mean
writing attacker-controlled keys to the database.
"""

import time

import netplay_index.settings as settings

# client IP -> ascending timestamps of recent failed attempts
_FAILURES = {}

# Hard ceiling on tracked addresses. The pruning in ``retry_after`` only ever
# touches the address that is currently asking, so a distributed attempt spread
# over many addresses would otherwise grow this dict without bound -- memory
# keyed by attacker input.
MAX_TRACKED_IPS = 10000


def _recent(ip, now):
    """Failed attempts for ``ip`` still inside the counting window."""
    cutoff = now - settings.LOGIN_FAILURE_WINDOW_SECONDS
    return [stamp for stamp in _FAILURES.get(ip, []) if stamp > cutoff]


def _sweep(now):
    """Keep the table bounded.

    Addresses whose window has fully expired go first. If a burst is still
    inside the window and the table is over the ceiling anyway, the least
    recently seen addresses are dropped instead: an address that stops trying
    loses its history rather than being allowed to grow the table without
    bound. Forgetting the quietest offenders costs nothing -- they are quiet.
    """
    if len(_FAILURES) <= MAX_TRACKED_IPS:
        return

    cutoff = now - settings.LOGIN_FAILURE_WINDOW_SECONDS
    for ip in [key for key, stamps in _FAILURES.items() if stamps[-1] <= cutoff]:
        del _FAILURES[ip]

    overflow = len(_FAILURES) - MAX_TRACKED_IPS
    if overflow <= 0:
        return

    oldest = sorted(_FAILURES, key=lambda key: _FAILURES[key][-1])
    for ip in oldest[:overflow]:
        del _FAILURES[ip]


def retry_after(ip):
    """Seconds ``ip`` must wait, or 0 when it may attempt a login now."""
    if not ip:
        return 0

    now = time.time()
    recent = _recent(ip, now)

    if recent:
        _FAILURES[ip] = recent
    else:
        _FAILURES.pop(ip, None)

    if len(recent) < settings.LOGIN_MAX_FAILURES:
        return 0

    # The oldest failure in the window decides when room frees up again.
    remaining = recent[0] + settings.LOGIN_FAILURE_WINDOW_SECONDS - now
    return max(1, int(remaining) + 1)


def note_failure(ip):
    """Record one failed attempt from ``ip``."""
    if not ip:
        return

    now = time.time()
    recent = _recent(ip, now)
    recent.append(now)
    _FAILURES[ip] = recent
    # Swept after the insert so the ceiling holds exactly. The entry just added
    # carries the newest timestamp, so it can never be the one evicted.
    _sweep(now)


def reset(ip):
    """Forget an IP's failures, called after a successful login."""
    if not ip:
        return

    _FAILURES.pop(ip, None)


def clear_all():
    """Drop all counters. Tests call this between cases."""
    _FAILURES.clear()
