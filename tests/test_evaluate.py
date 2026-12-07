from redzone.engine import Alert
from redzone.evaluate import score
from redzone.events import FAILURE, LOGIN, Event, Label


def mk(n):
    return [Event(i, float(i), LOGIN, "u", "ip", "d", "ua", FAILURE) for i in range(n)]


def alert(eid):
    return Alert(float(eid), eid, "r", "ip=x", 1)


def test_confusion_matrix_and_metrics():
    events = mk(10)
    labels = {i: Label(i, "credential_stuffing", "c1") for i in (0, 1, 2, 3)}
    alerts = [alert(0), alert(1), alert(8)]  # 2 TP, 1 FP
    rep = score(events, alerts, labels)
    assert (rep.tp, rep.fp, rep.fn, rep.tn) == (2, 1, 2, 5)
    assert rep.precision == 2 / 3
    assert rep.recall == 0.5


def test_campaign_time_to_detect_and_missed():
    events = mk(10)
    labels = {i: Label(i, "ticket_bot", "c1") for i in (2, 3, 4)}
    labels |= {i: Label(i, "credential_stuffing", "c2") for i in (6, 7)}
    rep = score(events, [alert(4)], labels)
    c1, c2 = rep.campaigns
    assert c1.time_to_detect == 2.0 and c1.flagged == 1
    assert c2.time_to_detect is None and c2.recall == 0.0


def test_per_rule_true_and_false_alerts():
    events = mk(4)
    labels = {0: Label(0, "ticket_bot", "c")}
    rep = score(events, [alert(0), alert(3)], labels)
    assert rep.rules["r"].true_alerts == 1 and rep.rules["r"].false_alerts == 1
