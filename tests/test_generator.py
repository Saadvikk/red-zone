from dataclasses import replace

from redzone.events import CRED_STUFFING, TICKET_BOT
from redzone.generator import SimConfig, generate

SMALL = SimConfig(n_users=300, duration_s=3600, drop_start_s=1800)


def test_deterministic_for_same_seed():
    a, la = generate(SMALL)
    b, lb = generate(SMALL)
    assert a == b and la == lb


def test_different_seed_differs():
    a, _ = generate(SMALL)
    b, _ = generate(replace(SMALL, seed=SMALL.seed + 1))
    assert a != b


def test_sorted_with_sequential_ids():
    events, _ = generate(SMALL)
    assert [e.event_id for e in events] == list(range(len(events)))
    assert all(x.ts <= y.ts for x, y in zip(events, events[1:]))


def test_labels_reference_real_events_and_cover_all_attack_types():
    events, labels = generate(SMALL)
    ids = {e.event_id for e in events}
    assert all(lb.event_id in ids for lb in labels)
    assert {lb.label for lb in labels} == {CRED_STUFFING, TICKET_BOT}
    assert 0 < len(labels) < len(events)
