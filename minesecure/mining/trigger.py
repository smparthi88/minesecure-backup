"""Need-based backup trigger mined from the change log.

Instead of backing up every fixed period, learn from historical activity:
  * the inter-change gap distribution -> a "session end" gap g (quantile),
  * the typical change mass per session -> a mass threshold theta.
A backup fires when a work session ends (no change for g seconds) or when the
un-backed-up change mass exceeds theta, whichever comes first.

Exposure (data-at-risk) is measured as the integral over time of the bytes
changed since the last backup (byte-seconds), the area a crash would lose.
"""
import numpy as np


def learn_trigger(times, masses, gap_q=0.75, mass_q=0.9):
    gaps = np.diff(np.sort(times))
    g = float(np.quantile(gaps[gaps > 0], gap_q)) if len(gaps) else 3600.0
    # session masses under that gap
    sess, cur = [], 0.0
    for i, m in enumerate(masses):
        cur += m
        if i == len(masses) - 1 or times[i + 1] - times[i] > g:
            sess.append(cur); cur = 0.0
    theta = float(np.quantile(sess, mass_q)) if sess else float(sum(masses))
    return g, theta


def mined_schedule(times, masses, g, theta):
    backups, pending = [], 0.0
    for i, (t, m) in enumerate(zip(times, masses)):
        pending += m
        nxt = times[i + 1] if i + 1 < len(times) else None
        if pending >= theta:
            backups.append(t); pending = 0.0
        elif nxt is None or nxt - t > g:
            backups.append(t + g); pending = 0.0
    return backups


def periodic_schedule(t0, t1, period):
    return list(np.arange(t0 + period, t1 + period, period))


def exposure(times, masses, backups, t_end):
    """byte-seconds of un-backed-up data, plus count of changes lost-on-crash."""
    b = np.sort(np.asarray(backups, float))
    total = 0.0
    for t, m in zip(times, masses):
        j = np.searchsorted(b, t, side="left")
        nb = b[j] if j < len(b) else t_end
        total += m * max(nb - t, 0)
    return total
