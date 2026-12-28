"""Log Notifier messages for opened and resolved problems.

Home Assistant's translations cover the UI, not the text a service call
carries, so the two languages live here. The language follows the instance
(``hass.config.language``); anything but German gets English.
"""

from __future__ import annotations

import json
import re
import unicodedata
from typing import Any

from .const import (
    LEVEL_INFO,
    NOTIFY_SOURCE,
    RULE_FOREIGN_DMARC_FAIL,
    RULE_OWN_DMARC_FAIL,
    RULE_OWN_PARTIAL_FAIL,
    RULE_POLICY_MISMATCH,
    RULE_REPORTS_MISSING,
    RULE_TLS_FAILURE,
    RULE_TLS_NO_POLICY,
)
from .tracker import EVENT_RESOLVED, Notification

TEXTS: dict[str, dict[str, str]] = {
    "en": {
        "D1.title": "DMARC fails for your own mail server",
        "D1.body": (
            "**{count}** message(s) from your server **{ip}** passed neither "
            "DKIM nor SPF aligned. Recipients reject them under your policy. "
            "Check the DKIM keys and the SPF record of {domain}."
        ),
        "D1.summary.title": "DMARC fails for {sources} of your own addresses",
        "D1.summary.body": (
            "**{count}** message(s) from **{sources}** addresses in your own "
            "networks passed neither DKIM nor SPF aligned. Check the DKIM keys "
            "and the SPF record of {domain}. The addresses with the most "
            "messages are listed below."
        ),
        "D2.title": "Foreign sender uses {domain}",
        "D2.body": (
            "**{count}** message(s) from **{ip}** claimed to come from "
            "{domain} and failed DMARC. Your policy tells recipients to "
            "reject them. If this source is one of yours, add its address "
            "under the integration's options."
        ),
        "D2.summary.title": "{sources} foreign senders use {domain}",
        "D2.summary.body": (
            "**{count}** message(s) from **{sources}** addresses claimed to "
            "come from {domain} and failed DMARC. Your policy tells recipients "
            "to reject them. The addresses with the most messages are listed "
            "below. If one of them is yours, add it under the integration's "
            "options."
        ),
        "D3.dkim.title": "DKIM signature {selector} fails at {reporters}",
        "D3.dkim.body": (
            "DMARC still passes because another mechanism holds, but there "
            "is no reserve left. Result: `{result}`. If this reporter cannot "
            "verify the key type, add an exception under the options."
        ),
        "D3.dkim-missing.title": "No DKIM signature in reports from {reporters}",
        "D3.dkim-missing.body": (
            "Mail from your server **{ip}** carried no DKIM signature of "
            "{domain}. DMARC passed on SPF alone."
        ),
        "D3.spf.title": "SPF fails for your own mail server at {reporters}",
        "D3.spf.body": (
            "SPF for {spf_domain} returned `{result}` for **{ip}**. DMARC "
            "passed on DKIM alone. Check that the SPF record lists this address."
        ),
        "D3.summary.title": "{sources} partial failures of your own mail server",
        "D3.summary.body": (
            "DMARC still passes, but DKIM or SPF failed in **{sources}** "
            "different ways. The most frequent are listed below. So many at "
            "once can also come from a forged report."
        ),
        "D4.title": "DMARC policy differs: {field}={found}",
        "D4.body": (
            "The reporters found `{field}={found}` in the DMARC record of "
            "{domain}, expected `{field}={expected}`. Check the TXT record "
            "`_dmarc.{domain}`."
        ),
        "D4.summary.title": "DMARC policy differs in {sources} ways",
        "D4.summary.body": (
            "The reports name **{sources}** different values that do not match "
            "the expected policy of {domain}. Check the TXT record "
            "`_dmarc.{domain}`. So many at once can also come from a forged "
            "report."
        ),
        "T1.title": "TLS delivery to {domain} fails: {result_type}",
        "T1.body": (
            "**{count}** session(s) could not be established with TLS. Mail "
            "to you may be delayed, bounced or delivered unencrypted."
        ),
        "T1.summary.title": "TLS delivery to {domain} fails in {sources} ways",
        "T1.summary.body": (
            "**{count}** session(s) could not be established with TLS, spread "
            "over **{sources}** combinations of MX host and reason. The most "
            "frequent are listed below. So many at once can also come from a "
            "forged report."
        ),
        "T2.title": "No MTA-STS or DANE policy for {domain}",
        "T2.body": (
            "Mail to you is delivered with opportunistic TLS only. This is a "
            "hint and is not repeated; it can be turned off under the options."
        ),
        "R1.title": "No DMARC reports from {reporter} for {days} days",
        "R1.body": (
            "Either no mail went to {reporter}, the `rua` address of the DMARC "
            "record is broken, or Stalwart no longer intercepts the reports."
        ),
        "resolved.title": "Resolved: {title}",
        "resolved.body": "Not seen in the reports any more.",
        "resolved.body.R1": "Reports arrive again.",
        "label.domain": "Domain",
        "label.source": "Source",
        "label.host": "Host",
        "label.messages": "Messages",
        "label.sessions": "Sessions",
        "label.reporters": "Reported by",
        "label.first_seen": "First seen",
        "label.last_seen": "Last seen",
        "label.mx": "MX host",
        "label.reason": "Reason",
        "label.last_received": "Last report",
        "label.selector": "Selector or address",
        "label.value": "Value",
        "never": "never",
    },
    "de": {
        "D1.title": "DMARC scheitert beim eigenen Mailserver",
        "D1.body": (
            "**{count}** Mail(s) von deinem Server **{ip}** haben weder DKIM "
            "noch SPF aligned bestanden. Empfänger weisen sie wegen deiner "
            "Richtlinie ab. Prüfe die DKIM-Schlüssel und den SPF-Eintrag von "
            "{domain}."
        ),
        "D1.summary.title": "DMARC scheitert bei {sources} eigenen Adressen",
        "D1.summary.body": (
            "**{count}** Mail(s) von **{sources}** Adressen aus deinen eigenen "
            "Netzen haben weder DKIM noch SPF aligned bestanden. Prüfe die "
            "DKIM-Schlüssel und den SPF-Eintrag von {domain}. Die Adressen mit "
            "den meisten Mails stehen unten."
        ),
        "D2.title": "Fremder Absender nutzt {domain}",
        "D2.body": (
            "**{count}** Mail(s) von **{ip}** gaben sich als {domain} aus und "
            "sind an DMARC gescheitert. Deine Richtlinie weist Empfänger an, "
            "sie abzulehnen. Gehört die Quelle zu dir, trag ihre Adresse in "
            "den Optionen der Integration ein."
        ),
        "D2.summary.title": "{sources} fremde Absender nutzen {domain}",
        "D2.summary.body": (
            "**{count}** Mail(s) von **{sources}** Adressen gaben sich als "
            "{domain} aus und sind an DMARC gescheitert. Deine Richtlinie "
            "weist Empfänger an, sie abzulehnen. Die Adressen mit den meisten "
            "Mails stehen unten. Gehört eine davon zu dir, trag sie in den "
            "Optionen der Integration ein."
        ),
        "D3.dkim.title": "DKIM-Signatur {selector} scheitert bei {reporters}",
        "D3.dkim.body": (
            "DMARC besteht noch, weil ein anderes Verfahren greift, aber ohne "
            "Reserve. Ergebnis: `{result}`. Prüft dieser Berichtsabsender den "
            "Schlüsseltyp nicht, trag in den Optionen eine Ausnahme ein."
        ),
        "D3.dkim-missing.title": "Keine DKIM-Signatur in Berichten von {reporters}",
        "D3.dkim-missing.body": (
            "Mails von deinem Server **{ip}** trugen keine DKIM-Signatur von "
            "{domain}. DMARC hat nur dank SPF bestanden."
        ),
        "D3.spf.title": "SPF scheitert beim eigenen Mailserver ({reporters})",
        "D3.spf.body": (
            "SPF für {spf_domain} ergab `{result}` für **{ip}**. DMARC hat nur "
            "dank DKIM bestanden. Prüfe, ob der SPF-Eintrag diese Adresse enthält."
        ),
        "D3.summary.title": "{sources} Teilfehler beim eigenen Mailserver",
        "D3.summary.body": (
            "DMARC besteht noch, aber DKIM oder SPF scheiterten auf "
            "**{sources}** verschiedene Arten. Die häufigsten stehen unten. So "
            "viele auf einmal können auch aus einem gefälschten Bericht stammen."
        ),
        "D4.title": "DMARC-Richtlinie weicht ab: {field}={found}",
        "D4.body": (
            "Die Berichtsabsender fanden `{field}={found}` im DMARC-Eintrag "
            "von {domain}, erwartet ist `{field}={expected}`. Prüfe den "
            "TXT-Eintrag `_dmarc.{domain}`."
        ),
        "D4.summary.title": "DMARC-Richtlinie weicht {sources}-fach ab",
        "D4.summary.body": (
            "Die Berichte nennen **{sources}** verschiedene Werte, die nicht "
            "zur erwarteten Richtlinie von {domain} passen. Prüfe den "
            "TXT-Eintrag `_dmarc.{domain}`. So viele auf einmal können auch aus "
            "einem gefälschten Bericht stammen."
        ),
        "T1.title": "TLS-Zustellung an {domain} scheitert: {result_type}",
        "T1.body": (
            "**{count}** Sitzung(en) konnten nicht per TLS aufgebaut werden. "
            "Mails an dich kommen eventuell verspätet, gar nicht oder "
            "unverschlüsselt an."
        ),
        "T1.summary.title": "TLS-Zustellung an {domain} scheitert {sources}-fach",
        "T1.summary.body": (
            "**{count}** Sitzung(en) konnten nicht per TLS aufgebaut werden, "
            "verteilt auf **{sources}** Kombinationen aus MX-Host und Grund. "
            "Die häufigsten stehen unten. So viele auf einmal können auch aus "
            "einem gefälschten Bericht stammen."
        ),
        "T2.title": "Keine MTA-STS- oder DANE-Richtlinie für {domain}",
        "T2.body": (
            "Mails an dich werden nur mit opportunistischem TLS zugestellt. "
            "Das ist ein Hinweis und wird nicht wiederholt; abschalten lässt "
            "er sich in den Optionen."
        ),
        "R1.title": "Seit {days} Tagen keine DMARC-Berichte von {reporter}",
        "R1.body": (
            "Entweder gingen keine Mails an {reporter}, die `rua`-Adresse im "
            "DMARC-Eintrag ist kaputt, oder Stalwart fängt die Berichte nicht "
            "mehr ab."
        ),
        "resolved.title": "Behoben: {title}",
        "resolved.body": "Taucht in den Berichten nicht mehr auf.",
        "resolved.body.R1": "Es kommen wieder Berichte an.",
        "label.domain": "Domain",
        "label.source": "Quelle",
        "label.host": "Host",
        "label.messages": "Mails",
        "label.sessions": "Sitzungen",
        "label.reporters": "Gemeldet von",
        "label.first_seen": "Zuerst gesehen",
        "label.last_seen": "Zuletzt gesehen",
        "label.mx": "MX-Host",
        "label.reason": "Grund",
        "label.last_received": "Letzter Bericht",
        "label.selector": "Selektor oder Adresse",
        "label.value": "Wert",
        "never": "nie",
    },
}

TAGS = {
    RULE_OWN_DMARC_FAIL: "dmarc",
    RULE_FOREIGN_DMARC_FAIL: "dmarc",
    RULE_OWN_PARTIAL_FAIL: "dmarc",
    RULE_POLICY_MISMATCH: "dmarc",
    RULE_REPORTS_MISSING: "dmarc",
    RULE_TLS_FAILURE: "tls-rpt",
    RULE_TLS_NO_POLICY: "tls-rpt",
}


# The columns of a summary before the count, where it is not just the source.
TOP_COLUMNS = {
    RULE_OWN_PARTIAL_FAIL: ("label.selector", "label.reporters"),
    RULE_POLICY_MISMATCH: ("label.value",),
    RULE_TLS_FAILURE: ("label.mx", "label.reason"),
}

# Longest single value from a report. DNS names may be longer; nobody reads
# them to the end.
MAX_TEXT = 100
# More reporters than this are not named in a message.
MAX_REPORTERS = 10

# What the card's Markdown reacts to. The underscore stays: selectors use it,
# and all it can do is set text in italics.
_MARKUP = re.compile(r"[\[\]`*~|<>\\#]")
_HTTP = re.compile(r"http(?=s?:)", re.IGNORECASE)
_MAILTO = re.compile(r"mailto:", re.IGNORECASE)


def plain(text: str) -> str:
    """Text from a report or a name server, safe inside a Markdown message.

    Whoever sends a report or runs the reverse zone of an address chooses this
    text. It must not become a link, formatting or a line of its own. Escaping
    with backslashes would do, but push notifications show them.
    """
    visible = "".join(
        " " if char.isspace() or category == "Cc" else char
        for char in text
        if (category := unicodedata.category(char)) == "Cc" or category[0] != "C"
    )
    text = " ".join(_MARKUP.sub("", visible).split())
    # After the removal, which could otherwise put a scheme back together.
    text = _MAILTO.sub("mailto ", _HTTP.sub("hxxp", text))
    return text if len(text) <= MAX_TEXT else f"{text[: MAX_TEXT - 1]}…"


def _plain(value: Any) -> Any:
    """``plain`` for every text in a parameter of a problem."""
    if isinstance(value, str):
        return plain(value)
    if isinstance(value, list | tuple):
        return [_plain(item) for item in value]
    return value


def plain_reporters(problem: dict[str, Any], limit: int = MAX_REPORTERS) -> list[str]:
    """The reporters of a problem; an ellipsis stands for those beyond."""
    reporters = problem.get("reporters") or []
    more = ["…"] if len(reporters) > limit else []
    return [plain(name) for name in reporters[:limit]] + more


def fit(text: str, limit: int) -> str:
    """Cut a text to ``limit`` bytes, as the recorder counts them.

    ``MAX_TEXT`` counts characters, and one of them takes up to four bytes.
    """

    def size(value: str) -> int:
        return len(json.dumps(value, ensure_ascii=False).encode()) - 2

    if size(text) <= limit:
        return text
    while size(text) > limit - len("…".encode()):
        text = text[:-1]
    return f"{text}…"


class _Defaults(dict[str, Any]):
    """Placeholders a problem does not carry render as a dash."""

    def __missing__(self, key: str) -> str:
        return "–"


def _texts(language: str) -> dict[str, str]:
    return TEXTS["de"] if language.lower().startswith("de") else TEXTS["en"]


def _text_key(problem: dict[str, Any], part: str) -> str:
    rule = problem["rule"]
    if "sources" in problem["params"]:
        return f"{rule}.summary.{part}"
    if rule == RULE_OWN_PARTIAL_FAIL:
        return f"{rule}.{problem['params'].get('mechanism', 'dkim')}.{part}"
    return f"{rule}.{part}"


def _cell(value: Any) -> Any:
    return "–" if value in (None, "") else value


def _field(label: str, value: Any, fmt: str | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {"label": label, "value": str(value)}
    if fmt:
        item["format"] = fmt
    return item


def _values(problem: dict[str, Any], domain: str) -> _Defaults:
    params = problem.get("params") or {}
    return _Defaults(
        {
            **{k: _plain(v) for k, v in params.items() if v is not None},
            "domain": domain,
            "count": problem.get("count", 0),
            "reporters": ", ".join(filter(None, plain_reporters(problem))) or "–",
        }
    )


def problem_title(problem: dict[str, Any], domain: str, language: str) -> str:
    """The headline of a problem, as the problem sensor lists it."""
    texts = _texts(language)
    return texts[_text_key(problem, "title")].format_map(_values(problem, domain))


def build_message(
    notification: Notification, domain: str, channel: str, language: str
) -> dict[str, Any]:
    """Service data for ``lognotifier.send``."""
    texts = _texts(language)
    problem = notification.problem
    params = {k: _plain(v) for k, v in (problem.get("params") or {}).items()}
    values = _values(problem, domain)
    title = texts[_text_key(problem, "title")].format_map(values)
    body = texts[_text_key(problem, "body")].format_map(values)
    level = problem["level"]
    if notification.event == EVENT_RESOLVED:
        title = texts["resolved.title"].format(title=title)
        body = texts.get(f"resolved.body.{problem['rule']}", texts["resolved.body"])
        level = LEVEL_INFO

    rows: list[list[dict[str, Any]]] = [[_field(texts["label.domain"], domain)]]
    if params.get("ip"):
        source = [_field(texts["label.source"], params["ip"])]
        if params.get("host"):
            source.append(_field(texts["label.host"], params["host"]))
        rows.append(source)
    if params.get("mx_host"):
        rows.append([_field(texts["label.mx"], params["mx_host"])])
    if params.get("reason"):
        rows.append([_field(texts["label.reason"], params["reason"])])
    counted = "label.sessions" if problem.get("kind") == "tls" else "label.messages"
    if problem["rule"] == RULE_REPORTS_MISSING:
        last = params.get("last_received")
        rows.append(
            [
                _field(texts["label.last_received"], last, "datetime")
                if last
                else _field(texts["label.last_received"], texts["never"])
            ]
        )
    else:
        rows.append(
            [
                _field(texts[counted], problem.get("count", 0)),
                _field(texts["label.reporters"], values["reporters"]),
            ]
        )
        rows.append(
            [
                _field(texts["label.first_seen"], problem["first_seen"], "datetime"),
                _field(texts["label.last_seen"], problem["last_seen"], "datetime"),
            ]
        )

    blocks: list[dict[str, Any]] = [{"type": "fields", "rows": rows}]
    if params.get("top"):
        blocks.append(
            {
                "type": "table",
                "columns": [
                    *(
                        texts[label]
                        for label in TOP_COLUMNS.get(problem["rule"], ("label.source",))
                    ),
                    {
                        "label": texts[counted],
                        "align": "right",
                        "format": "number",
                    },
                ],
                "rows": [[_cell(value) for value in row] for row in params["top"]],
            }
        )

    return {
        "channel_id": channel,
        "level": level,
        "title": title,
        "content": body,
        "source": NOTIFY_SOURCE,
        "tags": [TAGS.get(problem["rule"], "dmarc"), problem["rule"]],
        "blocks": blocks,
    }
