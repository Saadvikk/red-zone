from redzone.engine import Window


def test_count_and_expiry_boundary():
    w = Window(10)
    w.add(0, "a")
    w.add(5, "b")
    assert w.count() == 2
    w.add(10, "c")  # window is (0, 10], so the event at t=0 has expired
    assert w.count() == 2
    assert w.distinct() == 2


def test_distinct_tracks_repeats():
    w = Window(60)
    for t in (1, 2, 3):
        w.add(t, "same")
    w.add(4, "other")
    assert w.count() == 4
    assert w.distinct() == 2


def test_distinct_drops_when_last_copy_expires():
    w = Window(10)
    w.add(0, "a")
    w.add(1, "a")
    w.add(11, "b")  # both "a" events are now outside (1, 11]
    assert w.distinct() == 1
    assert w.count() == 1
