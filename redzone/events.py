"""Event schema, ground-truth labels, and JSONL helpers.

Labels live in a separate file keyed by event_id so the engine can never
"see" ground truth by accident. Events absent from the labels file are benign.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Iterator

# Event types
LOGIN = "login"
QUEUE_JOIN = "queue_join"
PURCHASE = "purchase"

# Outcomes
SUCCESS = "success"
FAILURE = "failure"

# Ground-truth attack labels
CRED_STUFFING = "credential_stuffing"
TICKET_BOT = "ticket_bot"


@dataclass(frozen=True, slots=True)
class Event:
    event_id: int
    ts: float  # seconds since simulation start
    type: str
    user_id: str
    ip: str
    device_id: str
    user_agent: str
    outcome: str

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"))

    @classmethod
    def from_json(cls, line: str) -> "Event":
        return cls(**json.loads(line))


@dataclass(frozen=True, slots=True)
class Label:
    event_id: int
    label: str
    campaign_id: str

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"))

    @classmethod
    def from_json(cls, line: str) -> "Label":
        return cls(**json.loads(line))


def write_events(path: str | Path, events: Iterable[Event]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(ev.to_json() + "\n")


def read_events(path: str | Path) -> Iterator[Event]:
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield Event.from_json(line)


def write_labels(path: str | Path, labels: Iterable[Label]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for lb in labels:
            f.write(lb.to_json() + "\n")


def read_labels(path: str | Path) -> dict[int, Label]:
    out: dict[int, Label] = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                lb = Label.from_json(line)
                out[lb.event_id] = lb
    return out
