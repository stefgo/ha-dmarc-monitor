"""Delivery while someone floods the server with forged reports.

On the real clock, unlike the other modules: a time limit cannot be tested
while time stands still.
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from homeassistant.core import HomeAssistant

from custom_components.dmarc_monitor import coordinator as coordinator_module
from custom_components.dmarc_monitor.const import OBJECT_DMARC, OBJECT_TLS

from .conftest import load

OWN = "192.0.2.10"
LOOKUP = "custom_components.dmarc_monitor.coordinator.socket.gethostbyaddr"


@pytest.fixture(autouse=True)
def frozen_time():
    """Overrides the frozen clock of the other modules."""


def forged_report(*sources: str) -> dict:
    """A report of today in which every source failed DMARC."""
    now = datetime.now(UTC)
    report = load("dmarc_google")
    report["id"] = "forged"
    report["receivedAt"] = now.isoformat()
    report["report"].update(
        reportId="forged",
        dateRangeBegin=(now - timedelta(days=1)).isoformat(),
        dateRangeEnd=now.isoformat(),
        records={
            str(index): {
                "sourceIp": source,
                "count": 4,
                "evaluatedDisposition": "reject",
                "evaluatedDkim": "fail",
                "evaluatedSpf": "fail",
                "headerFrom": "example.org",
                "envelopeFrom": "",
            }
            for index, source in enumerate(sources)
        },
    )
    return report


def foreign(count: int) -> list[str]:
    return [f"198.51.100.{index + 1}" for index in range(count)]


async def deliver(hass, entry, stalwart, lognotifier, *sources):
    """One cycle with a forged report; the messages about it.

    Without R1: on the real clock the fixtures are long out of date.
    """
    lognotifier.calls.clear()
    stalwart.add(OBJECT_DMARC, forged_report(*sources))
    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done()
    return [call for call in lognotifier.calls if "R1" not in call["tags"]]


def rules(calls):
    return [call["tags"][1] for call in calls]


async def test_a_silent_name_server_does_not_hold_up_the_messages(
    hass: HomeAssistant, setup_entry, stalwart, lognotifier, monkeypatch
):
    monkeypatch.setattr(coordinator_module, "RDNS_TIMEOUT", 0.2)
    release = threading.Event()
    recorded = []

    def hang(_ip):
        recorded.append(len(setup_entry.runtime_data.tracker.outbox))
        release.wait(10)
        raise OSError

    # Replaced, not mocked: the test framework runs a mock on the event loop.
    with patch(LOOKUP, new=hang):
        try:
            calls = await deliver(
                hass, setup_entry, stalwart, lognotifier, OWN, *foreign(3)
            )
            assert not release.is_set()
            assert rules(calls) == ["D1", "D2", "D2", "D2"]
            # Everything was recorded before the first lookup began.
            assert min(recorded) >= 4
        finally:
            release.set()


async def test_hostnames_are_looked_up_side_by_side(
    hass: HomeAssistant, setup_entry, stalwart, lognotifier
):
    # Opens only once all four lookups are under way.
    together = threading.Barrier(4)

    def lookup(ip):
        together.wait(3)
        return f"host-{ip}", [], [ip]

    with patch(LOOKUP, new=lookup):
        calls = await deliver(
            hass, setup_entry, stalwart, lognotifier, OWN, *foreign(3)
        )

    hosts = [call["blocks"][0]["rows"][1][1]["value"] for call in calls]
    assert hosts == [f"host-{ip}" for ip in (OWN, *foreign(3))]


async def test_only_addresses_are_looked_up(
    hass: HomeAssistant, setup_entry, stalwart, lognotifier
):
    """A name in place of the address would be a query of the sender's choice."""
    asked = []

    def lookup(ip):
        asked.append(ip)
        raise OSError

    with patch(LOOKUP, new=lookup):
        calls = await deliver(
            hass,
            setup_entry,
            stalwart,
            lognotifier,
            "tracker.example.net",
            "198.51.100.1",
        )

    assert asked == ["198.51.100.1"]
    assert rules(calls) == ["D2", "D2"]


async def test_a_flood_does_not_bury_the_own_server(
    hass: HomeAssistant, setup_entry, stalwart, lognotifier
):
    calls = await deliver(hass, setup_entry, stalwart, lognotifier, *foreign(150), OWN)

    assert rules(calls) == ["D1", "D2"]
    assert calls[1]["title"] == "150 foreign senders use example.org"
    assert not setup_entry.runtime_data.tracker.outbox

    attributes = hass.states.get("binary_sensor.example_org_mail_problem").attributes
    listed = attributes["problems"]
    assert len(listed) == 20
    assert listed[0]["rule"] == "D1"
    assert attributes["problem_count"] >= 151
    assert len(json.dumps(listed)) < 16384


async def test_made_up_tls_errors_do_not_bury_the_own_server(
    hass: HomeAssistant, setup_entry, stalwart, lognotifier
):
    now = datetime.now(UTC)
    report = load("tls_google")
    report["id"] = "forged-tls"
    report["receivedAt"] = now.isoformat()
    report["report"].update(
        dateRangeStart=(now - timedelta(days=1)).isoformat(),
        dateRangeEnd=now.isoformat(),
    )
    report["report"]["policies"]["0"].update(
        policyType="sts",
        totalFailedSessions=150,
        failureDetails={
            str(index): {
                "resultType": "certificateExpired",
                "failedSessionCount": 1,
                "receivingMxHostname": f"mx{index}.example.net",
            }
            for index in range(150)
        },
    )
    stalwart.add(OBJECT_TLS, report)

    calls = await deliver(hass, setup_entry, stalwart, lognotifier, OWN)

    assert rules(calls) == ["D1", "T1"]
    assert calls[1]["title"] == "TLS delivery to example.org fails in 150 ways"
    assert not setup_entry.runtime_data.tracker.outbox


async def test_the_most_important_message_goes_out_first(
    hass: HomeAssistant, setup_entry, stalwart, lognotifier
):
    calls = await deliver(hass, setup_entry, stalwart, lognotifier, *foreign(3), OWN)
    assert rules(calls) == ["D1", "D2", "D2", "D2"]


async def test_the_sensor_shows_foreign_text_as_plain_text(
    hass: HomeAssistant, setup_entry, stalwart, lognotifier
):
    """And even with long names the attributes fit into the recorder."""
    for index in range(30):
        report = forged_report(*foreign(20))
        report["id"] = f"forged-{index}"
        report["report"]["orgName"] = f"{index}[x](https://example.net) " + "x" * 300
        stalwart.add(OBJECT_DMARC, report)
    await setup_entry.runtime_data.async_refresh()
    await hass.async_block_till_done()

    state = hass.states.get("binary_sensor.example_org_mail_problem")
    listed = state.attributes["problems"]
    assert len(listed) == 20
    reporters = next(p for p in listed if p["rule"] == "D2")["reporters"]
    assert reporters[0].startswith("0x(hxxps://example.net) x")
    assert reporters[3:] == ["…"]
    assert len(json.dumps(dict(state.attributes)).encode()) < 16384


@pytest.mark.parametrize("char", ["x", "ä", "漢", "😀", '"'])
async def test_the_attributes_fit_whatever_the_characters(
    hass: HomeAssistant, setup_entry, stalwart, lognotifier, char
):
    """The recorder counts bytes, and one character takes up to four."""
    report = forged_report(OWN)
    report["report"]["orgName"] = char * 300
    report["report"]["records"]["0"].update(
        evaluatedSpf="pass",
        dkimResults={
            str(index): {
                "domain": "example.org",
                "selector": f"{index}{char * 300}",
                "result": "fail",
            }
            for index in range(30)
        },
    )
    stalwart.add(OBJECT_DMARC, report)
    await setup_entry.runtime_data.async_refresh()
    await hass.async_block_till_done()

    state = hass.states.get("binary_sensor.example_org_mail_problem")
    assert len(state.attributes["problems"]) == 20
    encoded = json.dumps(dict(state.attributes), ensure_ascii=False).encode()
    assert len(encoded) < 16384
