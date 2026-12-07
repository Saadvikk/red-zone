from redzone.engine import Engine, RuleSpec
from redzone.events import FAILURE, LOGIN, PURCHASE, SUCCESS, Event


def ev(i, ts, typ=LOGIN, user="u1", ip="1.1.1.1", outcome=FAILURE):
    return Event(i, ts, typ, user, ip, "d", "ua", outcome)


RULE = RuleSpec("fail_per_ip", LOGIN, "ip", 60, 3, "count", FAILURE)


def test_fires_at_threshold_not_before():
    eng = Engine([RULE])
    assert eng.process(ev(0, 0)) == []
    assert eng.process(ev(1, 1)) == []
    alerts = eng.process(ev(2, 2))
    assert [a.rule for a in alerts] == ["fail_per_ip"]
    assert alerts[0].entity == "ip=1.1.1.1"


def test_events_outside_window_do_not_accumulate():
    eng = Engine([RULE])
    for i, t in enumerate((0, 100, 200, 300)):
        assert eng.process(ev(i, t)) == []


def test_ignores_wrong_type_and_outcome():
    eng = Engine([RULE])
    for i in range(5):
        assert eng.process(ev(i, i, outcome=SUCCESS)) == []
        assert eng.process(ev(i + 10, i, typ=PURCHASE)) == []


def test_distinct_metric_counts_unique_users():
    spec = RuleSpec("fanout", LOGIN, "ip", 60, 3, "distinct", FAILURE)
    eng = Engine([spec])
    # Same user typing a wrong password repeatedly is not fan-out.
    for i in range(5):
        assert eng.process(ev(i, i, user="u1")) == []
    eng.process(ev(10, 6, user="u2"))
    assert [a.rule for a in eng.process(ev(11, 7, user="u3"))] == ["fanout"]


def test_state_is_tracked_per_entity():
    eng = Engine([RULE])
    for i in range(2):
        eng.process(ev(i, i, ip="1.1.1.1"))
        eng.process(ev(i + 10, i, ip="2.2.2.2"))
    assert eng.process(ev(99, 3, ip="3.3.3.3")) == []
