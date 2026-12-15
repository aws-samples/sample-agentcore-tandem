# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""rule-based monitoring of CMS Medicare Coverage Database documents (NCDs, final LCDs, articles).

The public Coverage API report endpoints list every document with its version and last-updated time,
with no API key or licence token (only CPT-bearing detail endpoints need the AMA licence token, and we
never call those). One run fetches each report once, whatever the number of rules.

Rules are parsed from the user's words in code, never by the model: an intent word plus a document id.
"""
from __future__ import annotations

import re

import httpx

BASE = "https://api.coverage.cms.gov/v1/reports/"
# kind -> (report path, last-updated field)
REPORTS = {"NCD": ("national-coverage-ncd/", "last_updated_sort"),
           "LCD": ("local-coverage-final-lcds/", "updated_on_sort"),
           "Article": ("local-coverage-articles/", "updated_on_sort")}
MCD = "https://www.cms.gov/medicare-coverage-database/view/"
MAX_RULES = 25

_WATCH = re.compile(r"\b(watch|track|monitor|alert me|notify me|tell me when|let me know when)\b", re.I)
_UNWATCH = re.compile(r"\b(stop watching|stop tracking|unwatch|remove (?:the |my )?alert(?: for)?)\b", re.I)
_LCD = re.compile(r"\b([LA])(\d{5})\b", re.I)
_NCD = re.compile(r"\bNCD\s*#?\s*(\d{2,3}(?:\.\d{1,2}){1,2})\b", re.I)
ALERT_LIST_WORDS = ("alerts", "my alerts", "show alerts", "show my alerts", "list alerts", "list my alerts")


def document_id(text: str) -> tuple[str, str] | None:
    """(kind, display id) for the first CMS document id in the text, or None."""
    if m := _NCD.search(text):
        return "NCD", m.group(1)
    if m := _LCD.search(text):
        prefix = m.group(1).upper()
        return ("LCD" if prefix == "L" else "Article"), f"{prefix}{m.group(2)}"
    return None


def parse(text: str) -> tuple[str, tuple[str, str] | None] | None:
    """('list', None), ('remove', doc) or ('watch', doc) for an alert command; None for anything else."""
    plain = text.strip().lower().rstrip(".!?")
    if plain in ALERT_LIST_WORDS:
        return "list", None
    doc = document_id(text)
    if doc is None:
        return None
    if _UNWATCH.search(text):
        return "remove", doc
    if _WATCH.search(text):
        return "watch", doc
    return None


def _url(kind: str, row: dict) -> str:
    url = str(row.get("url", ""))
    if url.startswith("https://www.cms.gov/"):
        return url
    if kind == "NCD" and url.startswith("/data/ncd?"):  # the NCD report gives an API path; link the MCD page
        return MCD + "ncd.aspx?" + url.split("?", 1)[1]
    return "https://www.cms.gov/medicare-coverage-database/search.aspx"


def index(kind: str, rows: list[dict]) -> dict[str, dict]:
    """display id -> newest version of that document. Older versions of a document are listed too."""
    updated_field = REPORTS[kind][1]
    found: dict[str, dict] = {}
    for row in rows:
        key = str(row.get("document_display_id", ""))
        try:
            version = int(row.get("document_version") or 0)
        except (TypeError, ValueError):
            continue
        if not key or (key in found and found[key]["version"] >= version):
            continue
        found[key] = {"kind": kind, "display_id": key, "version": version, "title": str(row.get("title", ""))[:200],
                      "updated": str(row.get(updated_field, "")), "url": _url(kind, row)}
    return found


class Coverage:
    """The three public reports. `fetch(kind)` raises on any HTTP or shape error: a failed fetch never
    looks like 'the document was removed'."""

    def __init__(self, http: httpx.Client | None = None):
        self.http = http or httpx.Client(timeout=30.0, follow_redirects=False)

    def fetch(self, kind: str) -> dict[str, dict]:
        response = self.http.get(BASE + REPORTS[kind][0])
        response.raise_for_status()
        body = response.json()
        rows = body.get("data") if isinstance(body, dict) else None
        if not isinstance(rows, list) or not rows:
            raise ValueError(f"CMS {kind} report has no data")
        return index(kind, rows)

    def lookup(self, kind: str, display_id: str) -> dict | None:
        return self.fetch(kind).get(display_id)


def when(updated: str) -> str:
    """'20261110140646' -> '2026-11-10'."""
    return f"{updated[:4]}-{updated[4:6]}-{updated[6:8]}" if re.match(r"^\d{8}", updated) else updated or "unknown"


def change(rule: dict, current: dict | None) -> str | None:
    """What changed since the rule last saw the document, in words; None when nothing did."""
    if current is None:
        return "It is no longer in the CMS list of current documents (it may have been retired or replaced)."
    if current["version"] != rule["version"]:
        return f"New version {current['version']} (was {rule['version']}), updated {when(current['updated'])}."
    if current["updated"] != rule["updated"]:
        return f"Updated {when(current['updated'])} (version {current['version']} unchanged)."
    if current["title"] != rule["title"]:
        return f"Title changed to \"{current['title']}\"."
    return None
