"""Command line interface: generate data, run the engine, or do both (demo)."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path

from .engine import Engine
from .evaluate import format_report, score
from .events import read_events, read_labels, write_events, write_labels
from .generator import SimConfig, generate


def _cmd_generate(args: argparse.Namespace) -> None:
    events, labels = generate(replace(SimConfig(), seed=args.seed))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_events(out / "events.jsonl", events)
    write_labels(out / "labels.jsonl", labels)
    print(f"wrote {len(events)} events ({len(labels)} malicious) to {out}/")


def _cmd_run(args: argparse.Namespace) -> None:
    events = list(read_events(args.events))
    labels = read_labels(args.labels)
    _report(events, labels, args.json)


def _cmd_demo(args: argparse.Namespace) -> None:
    events, labels = generate(replace(SimConfig(), seed=args.seed))
    header = f"generated {len(events)} events ({len(labels)} malicious), seed={args.seed}"
    if args.json:
        print(header, file=sys.stderr)
    else:
        print(header + "\n")
    _report(events, {lb.event_id: lb for lb in labels}, args.json)


def _report(events, labels, as_json: bool) -> None:
    alerts, stats = Engine().run(events)
    rep = score(events, alerts, labels)
    if as_json:
        print(json.dumps({
            "precision": rep.precision, "recall": rep.recall, "f1": rep.f1,
            "fpr": rep.false_positive_rate, "events_per_sec": stats.events_per_sec,
            "campaigns": [
                {"id": c.campaign_id, "recall": c.recall, "time_to_detect": c.time_to_detect}
                for c in rep.campaigns
            ],
        }, indent=2))
    else:
        print(format_report(rep, stats))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="redzone", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate", help="write synthetic events + labels to disk")
    g.add_argument("--out", default="data")
    g.add_argument("--seed", type=int, default=7)
    g.set_defaults(fn=_cmd_generate)

    r = sub.add_parser("run", help="replay an events file and score it")
    r.add_argument("--events", default="data/events.jsonl")
    r.add_argument("--labels", default="data/labels.jsonl")
    r.add_argument("--json", action="store_true")
    r.set_defaults(fn=_cmd_run)

    d = sub.add_parser("demo", help="generate in memory, run the engine, print the scorecard")
    d.add_argument("--seed", type=int, default=7)
    d.add_argument("--json", action="store_true")
    d.set_defaults(fn=_cmd_demo)

    args = p.parse_args(argv)
    args.fn(args)
    return 0
