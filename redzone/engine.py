"""Baseline detection engine (Milestone 1).

Detections are declared as data (`RuleSpec`) and executed by a generic
`ThresholdRule`. Milestone 2's rule DSL will compile down to the same specs.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from time import perf_counter
from typing import Iterable

from .events import FAILURE, LOGIN, PURCHASE, Event


class Window:
    """Sliding time window over (ts, item) pairs, covering (now - width, now].

    Keeps a running multiset of items so both `count()` (events) and
    `distinct()` (unique items) are O(1) reads and amortized O(1) updates.
    Events must arrive in non-decreasing timestamp order.
    """

    __slots__ = ("width", "last_ts", "_q", "_counts")

    def __init__(self, width: float) -> None:
        self.width = width
        self.last_ts = float("-inf")
        self._q: deque[tuple[float, str]] = deque()
        self._counts: dict[str, int] = {}

    def add(self, ts: float, item: str) -> None:
        self._q.append((ts, item))
        self._counts[item] = self._counts.get(item, 0) + 1
        self.last_ts = ts
        self.expire(ts)

    def expire(self, now: float) -> None:
        cutoff = now - self.width
        q, counts = self._q, self._counts
        while q and q[0][0] <= cutoff:
            _, item = q.popleft()
            remaining = counts[item] - 1
            if remaining:
                counts[item] = remaining
            else:
                del counts[item]

    def count(self) -> int:
        return len(self._q)

    def distinct(self) -> int:
        return len(self._counts)


@dataclass(frozen=True)
class RuleSpec:
    name: str
    event_type: str
    key: str  # Event attribute to group by: "ip" or "user_id"
    window_s: float
    threshold: int
    metric: str = "count"  # "count" of events, or "distinct" user_ids
    outcome: str | None = None
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class Alert:
    ts: float
    event_id: int
    rule: str
    entity: str
    value: int


class ThresholdRule:
    SWEEP_EVERY = 50_000

    def __init__(self, spec: RuleSpec) -> None:
        self.spec = spec
        self._windows: dict[str, Window] = {}
        self._ops = 0

    def observe(self, ev: Event) -> Alert | None:
        s = self.spec
        if ev.type != s.event_type or (s.outcome is not None and ev.outcome != s.outcome):
            return None
        key = getattr(ev, s.key)
        w = self._windows.get(key)
        if w is None:
            w = self._windows[key] = Window(s.window_s)
        w.add(ev.ts, ev.user_id)

        self._ops += 1
        if self._ops % self.SWEEP_EVERY == 0:
            self._sweep(ev.ts)

        value = w.count() if s.metric == "count" else w.distinct()
        if value >= s.threshold:
            return Alert(ev.ts, ev.event_id, s.name, f"{s.key}={key}", value)
        return None

    def _sweep(self, now: float) -> None:
        """Drop idle windows so state doesn't grow without bound."""
        stale = [k for k, w in self._windows.items() if w.last_ts <= now - w.width]
        for k in stale:
            del self._windows[k]

    @property
    def tracked_entities(self) -> int:
        return len(self._windows)


DEFAULT_RULES: tuple[RuleSpec, ...] = (
    RuleSpec("login_failures_per_ip", LOGIN, "ip", 60, 10, "count", FAILURE,
             tags=("ATT&CK T1110.001", "OWASP OAT-007")),
    RuleSpec("login_fanout_per_ip", LOGIN, "ip", 60, 6, "distinct", FAILURE,
             tags=("ATT&CK T1110.004", "OWASP OAT-008")),
    RuleSpec("purchase_burst_per_account", PURCHASE, "user_id", 10, 3, "count",
             tags=("OWASP OAT-005",)),
    RuleSpec("purchase_rate_per_ip", PURCHASE, "ip", 30, 15, "count",
             tags=("OWASP OAT-005",)),
)


@dataclass(frozen=True)
class RunStats:
    events: int
    seconds: float

    @property
    def events_per_sec(self) -> float:
        return self.events / self.seconds if self.seconds > 0 else float("inf")


class Engine:
    def __init__(self, rules: Iterable[RuleSpec] = DEFAULT_RULES) -> None:
        self.rules = [ThresholdRule(r) for r in rules]

    def process(self, ev: Event) -> list[Alert]:
        alerts = []
        for rule in self.rules:
            a = rule.observe(ev)
            if a is not None:
                alerts.append(a)
        return alerts

    def run(self, events: Iterable[Event]) -> tuple[list[Alert], RunStats]:
        alerts: list[Alert] = []
        n = 0
        t0 = perf_counter()
        for ev in events:
            alerts.extend(self.process(ev))
            n += 1
        return alerts, RunStats(n, perf_counter() - t0)
