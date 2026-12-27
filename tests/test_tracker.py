"""Opening, keeping and resolving problems across evaluations."""

from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta

from conftest import PACKAGE

models = importlib.import_module(f"{PACKAGE}.models")
tracker_mod = importlib.import_module(f"{PACKAGE}.tracker")

DAY = timedelta(days=1)
T0 = datetime(2026, 10, 27, tzinfo=UTC)


def finding(key="D2:198.51.100.7", rule="D2", level="WARNING", kind="dmarc", seen=T0):
    return models.Finding(
        key=key,
        rule=rule,
        level=level,
        kind=kind,
        first_seen=seen - DAY,
        last_seen=seen,
        count=1,
        params={"ip": "198.51.100.7"},
        reporters={"google.com"},
    )


def tracker():
    return tracker_mod.ProblemTracker(resolve_after=3 * DAY)


def events(items):
    return [(n.event, n.problem["key"]) for n in items]


def test_a_problem_is_reported_once():
    t = tracker()
    assert events(t.update([finding()], {"dmarc": T0}, T0 + DAY)) == [
        ("opened", "D2:198.51.100.7")
    ]
    assert t.update([finding()], {"dmarc": T0}, T0 + DAY) == []
    assert t.has_problem


def test_resolved_only_with_newer_reports():
    t = tracker()
    t.update([finding()], {"dmarc": T0}, T0)
    # Four days later, but no report since: no evidence, stays open.
    assert t.update([finding()], {"dmarc": T0}, T0 + 4 * DAY) == []
    # A newer report without the problem resolves it.
    result = t.update([finding()], {"dmarc": T0 + 3 * DAY}, T0 + 4 * DAY)
    assert events(result) == [("resolved", "D2:198.51.100.7")]
    assert not t.has_problem


def test_a_recurring_problem_is_reported_again():
    t = tracker()
    t.update([finding()], {"dmarc": T0}, T0)
    t.update([], {"dmarc": T0 + 4 * DAY}, T0 + 4 * DAY)
    again = finding(seen=T0 + 6 * DAY)
    assert events(t.update([again], {"dmarc": T0 + 6 * DAY}, T0 + 6 * DAY)) == [
        ("opened", "D2:198.51.100.7")
    ]


def test_old_findings_are_not_reported_on_first_start():
    t = tracker()
    assert t.update([finding(seen=T0 - 10 * DAY)], {"dmarc": T0}, T0) == []


def test_t2_is_reported_exactly_once():
    t = tracker()
    hint = finding(key="T2", rule="T2", level="INFO", kind="tls")
    assert events(t.update([hint], {"tls": T0}, T0)) == [("opened", "T2")]
    t.update([], {"tls": T0 + 5 * DAY}, T0 + 5 * DAY)
    later = finding(key="T2", rule="T2", level="INFO", kind="tls", seen=T0 + 9 * DAY)
    assert t.update([later], {"tls": T0 + 9 * DAY}, T0 + 9 * DAY) == []
    assert not t.open_problems()


def test_r1_resolves_as_soon_as_reports_return():
    t = tracker()
    quiet = finding(key="R1:google.com", rule="R1", level="INFO", kind="status")
    t.update([quiet], {}, T0)
    assert not t.has_problem  # INFO is a hint
    assert events(t.update([], {}, T0 + DAY)) == [("resolved", "R1:google.com")]


def test_state_survives_a_restart():
    t = tracker()
    t.update([finding()], {"dmarc": T0}, T0)
    restored = tracker()
    restored.load(t.as_dict())
    assert restored.update([finding()], {"dmarc": T0}, T0) == []
    assert len(restored.outbox) == 1


def foreign(count, seen=T0):
    found = []
    for index in range(count):
        ip = f"198.51.100.{index + 1}"
        item = finding(key=f"D2:{ip}", seen=seen)
        item.params = {"ip": ip}
        item.count = index + 1
        found.append(item)
    return found


def own(seen=T0):
    return finding(key="D1:192.0.2.10", rule="D1", level="ERROR", seen=seen)


def test_up_to_five_foreign_senders_are_reported_one_by_one():
    t = tracker()
    assert len(t.update(foreign(5), {"dmarc": T0}, T0)) == 5


def test_many_foreign_senders_share_one_message():
    t = tracker()
    sent = t.update([*foreign(150), own()], {"dmarc": T0}, T0)

    assert events(sent) == [("opened", "D1:192.0.2.10"), ("opened", "D2:*")]
    summary = sent[1].problem
    assert summary["count"] == sum(range(1, 151))
    assert summary["params"]["sources"] == 150
    assert summary["params"]["top"] == [
        [f"198.51.100.{n}", n] for n in range(150, 140, -1)
    ]
    # The problems themselves stay separate and are not reported again.
    assert len(t.open_problems()) == 151
    assert t.update([*foreign(150), own()], {"dmarc": T0}, T0) == []


def test_many_foreign_senders_are_resolved_in_one_message():
    t = tracker()
    t.update(foreign(6), {"dmarc": T0}, T0)
    later = T0 + 4 * DAY
    (gone,) = t.update([], {"dmarc": later}, later)
    assert (gone.event, gone.problem["key"]) == ("resolved", "D2:*")
    assert gone.problem["params"]["sources"] == 6


def test_errors_are_sent_first():
    t = tracker()
    hint = finding(key="T2", rule="T2", level="INFO", kind="tls")
    t.update([hint, *foreign(2), own()], {"dmarc": T0, "tls": T0}, T0)
    keys = [n.problem["key"] for n in t.next_notifications(10)]
    assert keys == ["D1:192.0.2.10", "D2:198.51.100.1", "D2:198.51.100.2", "T2"]
    assert len(t.next_notifications(2)) == 2


def test_a_full_outbox_drops_the_least_important(caplog):
    t = tracker()
    t.update([own()], {"dmarc": T0}, T0)
    # One at a time, so that nothing is summarized.
    for item in foreign(120):
        t.update([own(), item], {"dmarc": T0}, T0)

    keys = [n.problem["key"] for n in t.outbox]
    assert len(keys) == tracker_mod.MAX_OUTBOX
    assert keys[0] == "D1:192.0.2.10"
    assert keys[1] == "D2:198.51.100.22"  # the oldest warnings went
    assert "dropped the 1 least important" in caplog.text


def test_an_outdated_all_clear_is_not_sent_after_the_new_alarm():
    t = tracker()
    t.update([own()], {"dmarc": T0}, T0)
    t.update([], {"dmarc": T0 + 4 * DAY}, T0 + 4 * DAY)
    t.update([own(T0 + 6 * DAY)], {"dmarc": T0 + 6 * DAY}, T0 + 6 * DAY)
    assert [n.event for n in t.outbox] == ["opened", "opened"]


def test_a_stored_problem_from_the_future_resolves():
    """Written by 1.0.1, which believed the end date of a report."""
    old = tracker()
    old.update([finding(seen=T0 + 36500 * DAY)], {"dmarc": T0}, T0)
    old.outbox.clear()
    t = tracker()
    t.load(old.as_dict())

    # Without a newer report there is still no evidence.
    assert t.update([], {"dmarc": T0}, T0 + 4 * DAY) == []
    later = T0 + 5 * DAY
    (gone,) = t.update([], {"dmarc": later}, later)
    assert gone.event == "resolved"
    assert gone.problem["last_seen"] == T0.isoformat()
    assert gone.problem["first_seen"] <= gone.problem["last_seen"]
