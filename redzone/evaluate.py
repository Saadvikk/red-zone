"""Score engine alerts against ground-truth labels.

Event level:    an event is "flagged" if any rule fired on it.
Campaign level: did we catch the campaign at all, and how fast?
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable, Mapping

from .engine import Alert, RunStats
from .events import Event, Label


@dataclass
class CampaignResult:
    campaign_id: str
    label: str
    events: int
    flagged: int
    first_event_ts: float
    first_flag_ts: float | None

    @property
    def recall(self) -> float:
        return self.flagged / self.events if self.events else 0.0

    @property
    def time_to_detect(self) -> float | None:
        return None if self.first_flag_ts is None else self.first_flag_ts - self.first_event_ts


@dataclass
class RuleResult:
    alerts: int = 0
    true_alerts: int = 0

    @property
    def false_alerts(self) -> int:
        return self.alerts - self.true_alerts


@dataclass
class Report:
    tp: int
    fp: int
    fn: int
    tn: int
    campaigns: list[CampaignResult]
    rules: dict[str, RuleResult] = field(default_factory=dict)

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def false_positive_rate(self) -> float:
        return self.fp / (self.fp + self.tn) if (self.fp + self.tn) else 0.0


def score(events: Iterable[Event], alerts: Iterable[Alert], labels: Mapping[int, Label]) -> Report:
    alerts = list(alerts)
    flagged = {a.event_id for a in alerts}

    tp = fp = fn = tn = 0
    camp_events: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        malicious, hit = ev.event_id in labels, ev.event_id in flagged
        if malicious and hit:
            tp += 1
        elif malicious:
            fn += 1
        elif hit:
            fp += 1
        else:
            tn += 1
        if malicious:
            camp_events[labels[ev.event_id].campaign_id].append(ev)

    campaigns = []
    for cid, evs in sorted(camp_events.items()):
        hits = [e.ts for e in evs if e.event_id in flagged]
        campaigns.append(CampaignResult(
            cid, labels[evs[0].event_id].label, len(evs), len(hits),
            min(e.ts for e in evs), min(hits) if hits else None))

    rules: dict[str, RuleResult] = defaultdict(RuleResult)
    for a in alerts:
        r = rules[a.rule]
        r.alerts += 1
        r.true_alerts += a.event_id in labels
    return Report(tp, fp, fn, tn, campaigns, dict(rules))


def format_report(rep: Report, stats: RunStats | None = None) -> str:
    L: list[str] = []
    L.append("=== Event-level detection ===")
    L.append(f"precision {rep.precision:7.2%}   recall {rep.recall:7.2%}   F1 {rep.f1:6.3f}   FPR {rep.false_positive_rate:.4%}")
    L.append(f"TP {rep.tp}  FP {rep.fp}  FN {rep.fn}  TN {rep.tn}")
    L.append("")
    L.append("=== Per-campaign ===")
    L.append(f"{'campaign':<18}{'type':<21}{'events':>7}{'flagged':>9}{'recall':>8}{'time-to-detect':>16}")
    for c in rep.campaigns:
        ttd = "MISSED" if c.time_to_detect is None else f"{c.time_to_detect:.1f}s"
        L.append(f"{c.campaign_id:<18}{c.label:<21}{c.events:>7}{c.flagged:>9}{c.recall:>8.1%}{ttd:>16}")
    L.append("")
    L.append("=== Per-rule alerts ===")
    L.append(f"{'rule':<30}{'alerts':>8}{'true':>8}{'false':>8}")
    for name, r in sorted(rep.rules.items()):
        L.append(f"{name:<30}{r.alerts:>8}{r.true_alerts:>8}{r.false_alerts:>8}")
    if stats is not None:
        L.append("")
        L.append("=== Performance ===")
        L.append(f"{stats.events} events in {stats.seconds:.2f}s -> {stats.events_per_sec:,.0f} events/sec")
    return "\n".join(L)
