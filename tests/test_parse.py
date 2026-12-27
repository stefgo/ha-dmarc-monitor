"""Stalwart objects → data model."""

from __future__ import annotations

import importlib
from datetime import UTC, datetime

import pytest
from conftest import PACKAGE, fixture

parse = importlib.import_module(f"{PACKAGE}.parse")


def test_google_dmarc_report():
    report = parse.parse_dmarc_report(fixture("dmarc_google"))

    assert report.id == "d1"
    assert report.reporter == "google.com"
    assert report.begin == datetime(2026, 10, 26, tzinfo=UTC)
    assert report.policy.p == "reject"
    assert report.policy.testing is False
    (record,) = report.records
    assert record.source_ip == "192.0.2.10"
    assert record.dmarc_pass
    assert [r.result for r in record.dkim_results] == ["fail", "pass"]
    assert record.spf_results[0].scope == "mailfrom"


def test_lists_keyed_by_index_keep_their_order():
    """Stalwart sends JSON lists as objects: {"0": …, "1": …}."""
    obj = fixture("dmarc_google")
    signatures = obj["report"]["records"]["0"]["dkimResults"]
    for i in range(2, 11):
        signatures[str(i)] = {"domain": "example.org", "selector": f"s{i}"}
    (record,) = parse.parse_dmarc_report(obj).records

    selectors = [r.selector for r in record.dkim_results]
    assert selectors[:2] == ["v1-ed25519-20261020", "v1-rsa-20261020"]
    assert selectors[-2:] == ["s9", "s10"]


def test_plain_arrays_are_read_as_well():
    obj = fixture("dmarc_google")
    report = obj["report"]
    report["records"] = list(report["records"].values())
    record = report["records"][0]
    record["dkimResults"] = list(record["dkimResults"].values())
    record["spfResults"] = list(record["spfResults"].values())
    report["dateRangeStart"] = report.pop("dateRangeBegin")

    (parsed,) = parse.parse_dmarc_report(obj).records
    assert parsed.dmarc_pass
    assert len(parsed.dkim_results) == 2
    assert parsed.spf_results[0].result == "pass"


def test_tls_report_maps_policy_type():
    report = parse.parse_tls_report(fixture("tls_google"))

    assert report.reporter == "google inc."
    (policy,) = report.policies
    assert policy.policy_type == "nopolicyfound"
    assert (policy.successful, policy.failed) == (1, 0)


def test_tls_failure_names_follow_rfc_8460():
    obj = fixture("tls_google")
    obj["report"]["policies"]["0"].update(
        totalFailedSessions=3,
        failureDetails=[
            {
                "resultType": "certificateExpired",
                "failedSessionCount": 3,
                "receivingMxHostname": "mail.example.org",
            }
        ],
    )
    (failure,) = parse.parse_tls_report(obj).policies[0].failures

    assert failure.result_type == "certificate-expired"
    assert failure.mx_host == "mail.example.org"


@pytest.mark.parametrize(
    "value", ["2026-10-27T00:00:00Z", "2026-10-27T01:00:00+01:00", 1793059200]
)
def test_dates_in_any_common_form(value):
    assert parse.parse_datetime(value) == datetime(2026, 10, 27, tzinfo=UTC)


@pytest.mark.parametrize(
    "value", ["9999-12-31T23:59:59-01:00", "0001-01-01T00:00:00+01:00", "soon", 1e300]
)
def test_an_impossible_date_is_no_date(value):
    assert parse.parse_datetime(value) is None


def test_a_report_without_dates_is_refused():
    obj = fixture("dmarc_google")
    del obj["report"]["dateRangeBegin"]
    with pytest.raises(parse.ParseError):
        parse.parse_dmarc_report(obj)


def test_missing_optional_fields_cost_nothing():
    obj = fixture("dmarc_google")
    record = obj["report"]["records"]["0"]
    for key in ("dkimResults", "spfResults", "count"):
        del record[key]
    (parsed,) = parse.parse_dmarc_report(obj).records
    assert parsed.count == 0
    assert parsed.dkim_results == ()


FAR = "2126-01-01T00:00:00Z"


@pytest.mark.parametrize(
    ("name", "begin_key"),
    [("dmarc_google", "dateRangeBegin"), ("tls_google", "dateRangeStart")],
)
def test_a_period_ends_when_the_report_arrived_at_the_latest(name, begin_key):
    read = parse.parse_dmarc_report if "dmarc" in name else parse.parse_tls_report
    obj = fixture(name)
    received = parse.parse_datetime(obj["receivedAt"])
    begin = parse.parse_datetime(obj["report"][begin_key])

    obj["report"]["dateRangeEnd"] = FAR
    report = read(obj)
    assert (report.begin, report.end, report.received_at) == (begin, received, received)

    # Entirely in the future: the begin follows the end.
    obj["report"][begin_key] = FAR
    report = read(obj)
    assert (report.begin, report.end) == (received, received)


def test_without_a_time_of_receipt_the_present_is_the_limit():
    obj = fixture("dmarc_google")
    del obj["receivedAt"]
    end = parse.parse_datetime(obj["report"]["dateRangeEnd"])
    assert parse.parse_dmarc_report(obj).received_at == end

    obj["report"]["dateRangeEnd"] = FAR
    report = parse.parse_dmarc_report(obj)
    assert report.end == report.received_at <= datetime.now(UTC)
