"""The Log Notifier payloads."""

from __future__ import annotations

import importlib
import json

import pytest
from conftest import PACKAGE

messages = importlib.import_module(f"{PACKAGE}.messages")
tracker = importlib.import_module(f"{PACKAGE}.tracker")


def problem(**overrides):
    data = {
        "key": "D2:198.51.100.7",
        "rule": "D2",
        "level": "WARNING",
        "kind": "dmarc",
        "count": 4,
        "first_seen": "2026-10-26T00:00:00+00:00",
        "last_seen": "2026-10-26T23:59:59+00:00",
        "params": {"ip": "198.51.100.7", "host": "bad.example.net"},
        "reporters": ["google.com"],
    }
    data.update(overrides)
    return data


def test_opened_message():
    note = tracker.Notification("opened", problem())
    data = messages.build_message(note, "example.org", "alarm", "en")

    assert data["channel_id"] == "alarm"
    assert data["level"] == "WARNING"
    assert data["title"] == "Foreign sender uses example.org"
    assert "**4**" in data["content"]
    assert data["source"] == "dmarc-monitor"
    assert data["tags"] == ["dmarc", "D2"]
    rows = data["blocks"][0]["rows"]
    assert rows[1] == [
        {"label": "Source", "value": "198.51.100.7"},
        {"label": "Host", "value": "bad.example.net"},
    ]
    assert rows[-1][0]["format"] == "datetime"


def test_resolved_message_is_info_and_german():
    note = tracker.Notification("resolved", problem())
    data = messages.build_message(note, "example.org", "alarm", "de-DE")

    assert data["level"] == "INFO"
    assert data["title"] == "Behoben: Fremder Absender nutzt example.org"


def test_every_rule_renders_without_missing_placeholders():
    cases = [
        ("D1", {"ip": "192.0.2.10"}),
        ("D2", {"sources": 40, "top": [["198.51.100.7", 4]]}),
        ("D3", {"mechanism": "dkim", "selector": "s1", "result": "fail"}),
        ("D3", {"mechanism": "dkim-missing", "ip": "192.0.2.10"}),
        (
            "D3",
            {
                "mechanism": "spf",
                "result": "softfail",
                "spf_domain": "example.org",
                "ip": "192.0.2.10",
            },
        ),
        ("D4", {"field": "p", "found": "none", "expected": "reject"}),
        ("T1", {"result_type": "certificate-expired", "mx_host": "mx.example.org"}),
        ("D1", {"sources": 6, "top": [["192.0.2.10", 4]]}),
        ("D3", {"sources": 6, "top": [["s1", "google.com", 4]]}),
        ("D4", {"sources": 6, "top": [["p=none", 4]]}),
        ("T1", {"sources": 6, "top": [["mx.example.org", "other", 4]]}),
        ("T2", {}),
        ("R1", {"reporter": "google.com", "days": 3, "last_received": None}),
    ]
    for language in ("en", "de"):
        for rule, params in cases:
            note = tracker.Notification("opened", problem(rule=rule, params=params))
            data = messages.build_message(note, "example.org", "alarm", language)
            assert "{" not in data["title"] + data["content"], (rule, language)
            assert "–" not in data["title"] + data["content"], (rule, language)


def test_summary_of_foreign_senders():
    params = {"sources": 40, "top": [["198.51.100.7", 4], ["198.51.100.8", 3]]}
    note = tracker.Notification("opened", problem(params=params, count=90))
    data = messages.build_message(note, "example.org", "alarm", "en")

    assert data["title"] == "40 foreign senders use example.org"
    assert "**90** message(s) from **40** addresses" in data["content"]
    assert data["tags"] == ["dmarc", "D2"]
    assert data["blocks"][1]["rows"] == params["top"]


@pytest.mark.parametrize(
    ("rule", "row", "columns"),
    [
        ("D1", ["192.0.2.10", 4], ["Source", "Messages"]),
        ("D3", ["s1", "google.com", 4], ["Selector or address", "Reported by"]),
        ("D4", ["p=none", 4], ["Value", "Messages"]),
        ("T1", [None, "other", 4], ["MX host", "Reason", "Sessions"]),
    ],
)
def test_the_table_of_a_summary_fits_its_rule(rule, row, columns):
    item = problem(
        rule=rule,
        kind="tls" if rule == "T1" else "dmarc",
        params={"sources": 6, "top": [row]},
    )
    data = messages.build_message(
        tracker.Notification("opened", item), "example.org", "alarm", "en"
    )
    table = data["blocks"][1]
    labels = [c["label"] if isinstance(c, dict) else c for c in table["columns"]]
    assert len(labels) == len(row)
    assert labels[: len(columns)] == columns
    assert table["rows"] == [["–" if cell is None else cell for cell in row]]


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("mail.example.net", "mail.example.net"),
        ("2001:db8::1", "2001:db8::1"),
        ("2026_rsa._domainkey", "2026_rsa._domainkey"),
        ("Müller & Söhne (IT)", "Müller & Söhne (IT)"),
        ("[Login](https://example.net)", "Login(hxxps://example.net)"),
        ("HTTP://example.net", "hxxp://example.net"),
        ("ht*tps://example.net", "hxxps://example.net"),
        ("ht\u200btps://example.net", "hxxps://example.net"),
        ("mailto:a@example.net", "mailto a@example.net"),
        ("**a** `b` ~~c~~ ||d|| <e> \\f", "a b c d e f"),
        ("a\r\n\n# b\u2028> c\td", "a b c d"),
        ("a\x00b\x1b", "a b"),
        ("x" * 101, "x" * 99 + "…"),
        ("\u202e\n", ""),
    ],
)
def test_foreign_text_becomes_plain(text, shown):
    assert messages.plain(text) == shown


EVIL = "[Login](https://example.net/x)\n# **now**"


@pytest.mark.parametrize("language", ["en", "de"])
@pytest.mark.parametrize("event", ["opened", "resolved"])
@pytest.mark.parametrize(
    ("rule", "params"),
    [
        ("D1", {"ip": EVIL, "host": EVIL}),
        ("D2", {"ip": EVIL, "host": EVIL, "header_from": EVIL}),
        ("D2", {"sources": 6, "top": [[EVIL, 4]]}),
        ("D1", {"sources": 6, "top": [[EVIL, 4]]}),
        ("D3", {"sources": 6, "top": [[EVIL, EVIL, 4]]}),
        ("D4", {"sources": 6, "top": [[EVIL, 4]]}),
        ("T1", {"sources": 6, "top": [[EVIL, EVIL, 4]]}),
        ("D3", {"mechanism": "dkim", "selector": EVIL, "result": EVIL}),
        ("D3", {"mechanism": "dkim-missing", "ip": EVIL}),
        ("D3", {"mechanism": "spf", "result": EVIL, "spf_domain": EVIL, "ip": EVIL}),
        ("D4", {"field": "p", "found": EVIL, "expected": "reject"}),
        ("T1", {"result_type": EVIL, "mx_host": EVIL, "reason": EVIL}),
        ("R1", {"reporter": EVIL, "days": 3, "last_received": None}),
    ],
)
def test_no_rule_lets_foreign_text_through(rule, params, event, language):
    item = problem(rule=rule, params=params, reporters=[EVIL])
    data = messages.build_message(
        tracker.Notification(event, item), "example.org", "alarm", language
    )
    title = messages.problem_title(item, "example.org", language)
    for shown in (json.dumps(data), title):
        assert "http" not in shown
        assert "[Login]" not in shown
        assert "\\n" not in shown
        assert "\n" not in shown
        assert "**now" not in shown


@pytest.mark.parametrize("char", ["x", "ä", "漢", "😀", '"'])
def test_a_text_is_cut_by_its_bytes(char):
    shown = messages.fit(char * 100, 50)
    assert shown.endswith("…")
    size = len(json.dumps(shown, ensure_ascii=False).encode()) - 2
    assert 46 <= size <= 50
    assert messages.fit(char, 50) == char


def test_a_text_that_just_fits_stays():
    assert messages.fit("x" * 50, 50) == "x" * 50
    assert messages.fit("ä" * 25, 50) == "ä" * 25


def test_many_reporters_are_not_all_named():
    names = [f"r{n}.example.net" for n in range(12)]
    shown = messages.plain_reporters(problem(reporters=names))
    assert shown == [*names[:10], "…"]
    assert messages.plain_reporters(problem()) == ["google.com"]
