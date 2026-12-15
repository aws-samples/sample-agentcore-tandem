# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""The user's own time zone for dates and meeting times.

Microsoft Graph mailbox settings name zones the Windows way ("India Standard Time"); Python needs IANA names
("Asia/Kolkata"). `tzdata` ships the zone database, so this works on hosts without /usr/share/zoneinfo.
"""
from __future__ import annotations
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

# ponytail: the common Windows zone names only (Unicode CLDR windowsZones). Unknown names fall back to UTC and say so;
# upgrade: the full CLDR table.
WINDOWS_TO_IANA = {
    "UTC": "UTC", "GMT Standard Time": "Europe/London", "Greenwich Standard Time": "Atlantic/Reykjavik",
    "W. Europe Standard Time": "Europe/Berlin", "Romance Standard Time": "Europe/Paris",
    "Central Europe Standard Time": "Europe/Budapest", "Central European Standard Time": "Europe/Warsaw",
    "E. Europe Standard Time": "Europe/Chisinau", "FLE Standard Time": "Europe/Kiev", "GTB Standard Time": "Europe/Bucharest",
    "Israel Standard Time": "Asia/Jerusalem", "Arabian Standard Time": "Asia/Dubai", "Pakistan Standard Time": "Asia/Karachi",
    "India Standard Time": "Asia/Kolkata", "Sri Lanka Standard Time": "Asia/Colombo", "Nepal Standard Time": "Asia/Kathmandu",
    "Bangladesh Standard Time": "Asia/Dhaka", "SE Asia Standard Time": "Asia/Bangkok", "China Standard Time": "Asia/Shanghai",
    "Singapore Standard Time": "Asia/Singapore", "Tokyo Standard Time": "Asia/Tokyo", "Korea Standard Time": "Asia/Seoul",
    "AUS Eastern Standard Time": "Australia/Sydney", "E. Australia Standard Time": "Australia/Brisbane",
    "W. Australia Standard Time": "Australia/Perth", "New Zealand Standard Time": "Pacific/Auckland",
    "Eastern Standard Time": "America/New_York", "Central Standard Time": "America/Chicago",
    "Mountain Standard Time": "America/Denver", "US Mountain Standard Time": "America/Phoenix",
    "Pacific Standard Time": "America/Los_Angeles", "Alaskan Standard Time": "America/Anchorage",
    "Hawaiian Standard Time": "Pacific/Honolulu", "Atlantic Standard Time": "America/Halifax",
    "Canada Central Standard Time": "America/Regina", "SA Pacific Standard Time": "America/Bogota",
    "E. South America Standard Time": "America/Sao_Paulo", "Argentina Standard Time": "America/Buenos_Aires",
    "South Africa Standard Time": "Africa/Johannesburg", "Egypt Standard Time": "Africa/Cairo",
    "Russian Standard Time": "Europe/Moscow", "Turkey Standard Time": "Europe/Istanbul",
}


def zone(name: str) -> ZoneInfo:
    """A Windows or IANA zone name as a ZoneInfo; UTC when the name is unknown."""
    name = (name or "").strip()
    for candidate in (WINDOWS_TO_IANA.get(name), name):
        if candidate:
            try:
                return ZoneInfo(candidate)
            except (ZoneInfoNotFoundError, ValueError):
                pass
    return ZoneInfo("UTC")


def known(name: str) -> bool:
    return str(zone(name)) != "UTC" or (name or "").strip() in ("UTC", "Etc/UTC", "Coordinated Universal Time")


def today(name: str, now: datetime | None = None) -> str:
    """The user's local date, e.g. 'Friday 20 November 2026'."""
    return (now or datetime.now(timezone.utc)).astimezone(zone(name)).strftime("%A %d %B %Y")


def convert(local: str, from_name: str, to_name: str) -> str:
    """An ISO 8601 date-time without offset, read in `from_name` and written in `to_name` (seconds precision)."""
    start = datetime.fromisoformat(local[:19]).replace(tzinfo=zone(from_name))
    return start.astimezone(zone(to_name)).replace(tzinfo=None).isoformat(timespec="seconds")


def work_days(name: str, first: str = "", last: str = "", count: int = 5, now: datetime | None = None) -> tuple[str, str]:
    """(first, last) search days as YYYY-MM-DD in the user's zone: given ones, or from the next working day over
    `count` working days. Weekends are skipped for the defaults only."""
    from datetime import date, timedelta
    today_local = (now or datetime.now(timezone.utc)).astimezone(zone(name)).date()
    def parse(text: str) -> date | None:
        try:
            return date.fromisoformat(text[:10]) if text else None
        except ValueError:
            return None
    start = parse(first)
    if start is None or start < today_local:
        start = today_local + timedelta(days=1)
        while start.weekday() >= 5:
            start += timedelta(days=1)
    end = parse(last)
    if end is None or end < start:
        end, left = start, count - 1
        while left:
            end += timedelta(days=1)
            if end.weekday() < 5:
                left -= 1
    return start.isoformat(), min(end, start + timedelta(days=31)).isoformat()


def span(start: str, end: str, name: str) -> str:
    """'Mon 24 Nov 2026, 08:00-08:30 (India Standard Time)' for times already in `name`."""
    a, b = datetime.fromisoformat(start[:19]), datetime.fromisoformat(end[:19])
    end_text = b.strftime("%H:%M") if a.date() == b.date() else b.strftime("%a %d %b %Y, %H:%M")
    return f"{a.strftime('%a %d %b %Y, %H:%M')}-{end_text} ({name or 'UTC'})"
