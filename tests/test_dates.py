"""Forged report dates, from the stored object to the message."""

from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta

import pytest
from conftest import PACKAGE

analysis = importlib.import_module(f"{PACKAGE}.analysis")
parse = importlib.import_module(f"{PACKAGE}.parse")
tracker = importlib.import_module(f"{PACKAGE}.tracker")

DAY = timedelta(days=1)
T0 = datetime(2026, 10, 1, 12, tzinfo=UTC)
FAR = "2126-01-01T00:00:00Z"
OWN = "192.0.2.10"
FOREIGN = "198.51.100.7"


def dmarc(day, *, ip=OWN, ok=True, end=None):
    received = T0 + day * DAY
    verdict = "pass" if ok else "fail"
    return parse.parse_dmarc_report(
        {
            "id": f"d{day}{ip}",
            "receivedAt": received.isoformat(),
            "report": {
                "orgName": "google.com",
                "policyDomain": "example.org",
                "policyDisposition": "reject",
                "dateRangeBegin": (received - DAY).isoformat(),
                "dateRangeEnd": end or (received - DAY / 2).isoformat(),
                "records": [
                    {
                        "sourceIp": ip,
                        "count": 50,
                        "evaluatedDkim": verdict,
                        "evaluatedSpf": verdict,
                        "dkimResults": [
                            {"domain": "example.org", "selector": "s", "result": "pass"}
                        ],
                    }
                ],
            },
        }
    )


def tls(day, *, failed=0, end=None):
    received = T0 + day * DAY
    return parse.parse_tls_report(
        {
            "id": f"t{day}",
            "receivedAt": received.isoformat(),
            "report": {
                "organizationName": "Google Inc.",
                "dateRangeStart": (received - DAY).isoformat(),
                "dateRangeEnd": end or (received - DAY / 2).isoformat(),
                "policies": [
                    {
                        "policyType": "sts",
                        "policyDomain": "example.org",
                        "totalFailedSessions": failed,
                    }
                ],
            },
        }
    )


def simulate(days, dmarc_reports=(), tls_reports=()):
    """One cycle a day; what was reported when, and the statistics per day."""
    cfg = analysis.RuleConfig(
        domain="example.org",
        own_networks=analysis.parse_networks([OWN]),
        watched_reporters=(),
    )
    problems = tracker.ProblemTracker(3 * DAY)
    log, stats = [], []
    for day in range(days):
        now = T0 + day * DAY + timedelta(hours=1)
        result = analysis.evaluate(
            [r for r in dmarc_reports if r.received_at <= now],
            [r for r in tls_reports if r.received_at <= now],
            cfg,
            now,
        )
        stats.append(result.stats)
        for note in problems.update(result.findings, result.latest_end, now):
            log.append((day, note.event, note.problem["key"]))
    return log, stats


@pytest.mark.parametrize("end", [None, FAR])
def test_a_forged_dmarc_problem_resolves_whatever_its_end_date(end):
    clean = [dmarc(day) for day in range(20)]
    forged = dmarc(5, ip=FOREIGN, ok=False, end=end)
    log, stats = simulate(20, [*clean, forged])

    key = f"D2:{FOREIGN}"
    assert log == [(5, "opened", key), (8, "resolved", key)]
    assert sum(s.failed > 0 for s in stats) == 7


@pytest.mark.parametrize("end", [None, FAR])
def test_a_forged_tls_problem_resolves_whatever_its_end_date(end):
    clean = [tls(day) for day in range(20) if day != 5]
    log, stats = simulate(20, (), [*clean, tls(5, failed=3, end=end)])

    key = "T1:unknown:-"
    assert log == [(5, "opened", key), (8, "resolved", key)]
    assert sum(s.tls_failed > 0 for s in stats) == 7


def test_a_clean_report_from_the_future_is_no_evidence_for_later():
    """After the real failure on day 10 nobody reports any more."""
    log, _ = simulate(40, [dmarc(2, end=FAR), dmarc(10, ok=False)])
    assert log == [(10, "opened", f"D1:{OWN}")]
