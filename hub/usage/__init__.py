"""Transactional quota reservation and rolling provider cooldowns."""

from dataclasses import dataclass
from datetime import datetime, timezone
import math
import time
from uuid import uuid4


class BudgetExhausted(RuntimeError):
    pass


@dataclass(frozen=True)
class Limit:
    percent: int
    daily_tokens: int
    weekly_tokens: int
    daily_requests: int
    weekly_requests: int

    def __post_init__(self):
        if type(self.percent) is not int or not 0 <= self.percent <= 100:
            raise ValueError("percentage must be 0-100")
        for value in (
            self.daily_tokens,
            self.weekly_tokens,
            self.daily_requests,
            self.weekly_requests,
        ):
            if type(value) is not int or value < 0:
                raise ValueError("limit must be a known nonnegative integer")


class Usage:
    def __init__(self, store, limits, clock=time.time):
        self.store = store
        self.limits = dict(limits)
        self.clock = clock

    def status(self, db, provider, now):
        quota = self.limits[provider]
        day = now - now % 86400
        week = day - datetime.fromtimestamp(now, timezone.utc).weekday() * 86400
        result = []
        for start, token_limit, request_limit in (
            (day, quota.daily_tokens, quota.daily_requests),
            (week, quota.weekly_tokens, quota.weekly_requests),
        ):
            row = db.execute(
                "SELECT coalesce(sum(tokens),0),coalesce(sum(requests),0) FROM usage_ledger WHERE provider=? AND stamp>=?",
                (provider, start),
            ).fetchone()
            result.extend(
                [
                    (row[0], token_limit * quota.percent // 100),
                    (row[1], request_limit * quota.percent // 100),
                ]
            )
        return result

    def reserve(self, provider, tokens):
        if type(tokens) is not int or tokens <= 0:
            raise ValueError("positive token reservation required")
        now = self.clock()
        with self.store.transaction() as db:
            cooldown = db.execute(
                "SELECT until FROM cooldown WHERE provider=?", (provider,)
            ).fetchone()
            if cooldown and cooldown[0] > now:
                raise BudgetExhausted("provider cooldown")
            windows = self.status(db, provider, now)
            # Leave the final 15% of Jarvis's allotment for owner-directed conservation.
            if any(
                cap <= 0 or (used + needed) * 100 > cap * 85
                for (used, cap), needed in zip(windows, (tokens, 1, tokens, 1))
            ):
                raise BudgetExhausted("allocation conservation")
            ident = uuid4().hex
            db.execute(
                "INSERT INTO usage_ledger(id,provider,stamp,tokens) VALUES(?,?,?,?)",
                (ident, provider, now, tokens),
            )
            return ident

    def settle(self, ident, actual_tokens):
        if type(actual_tokens) is not int or actual_tokens < 0:
            raise ValueError("invalid metered usage")
        with self.store.transaction() as db:
            row = db.execute(
                "SELECT tokens,settled FROM usage_ledger WHERE id=?", (ident,)
            ).fetchone()
            if row is None or row["settled"]:
                raise ValueError("unknown or settled reservation")
            db.execute(
                "UPDATE usage_ledger SET tokens=?, settled=1 WHERE id=?",
                (actual_tokens, ident),
            )
            overrun = actual_tokens > row["tokens"]
        if overrun:
            raise BudgetExhausted("provider exceeded reservation; usage charged")

    def defer(self, provider, seconds):
        if (
            not isinstance(seconds, (float, int))
            or not math.isfinite(seconds)
            or seconds < 0
        ):
            raise ValueError("retry delay invalid")
        with self.store.transaction() as db:
            db.execute(
                "INSERT INTO cooldown VALUES(?,?) ON CONFLICT(provider) DO UPDATE SET until=max(until,excluded.until)",
                (provider, self.clock() + seconds),
            )

    def meter(self, provider):
        with self.store.transaction() as db:
            windows = self.status(db, provider, self.clock())
            ratio = max((used / cap if cap else 1) for used, cap in windows)
            return {
                "fraction": ratio,
                "warning": ratio >= 0.70,
                "conserve": ratio >= 0.85,
                "windows": windows,
            }
