# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Build the Teams app package (manifest + icons) for this environment's Tandem Bot app.

    TANDEM_BOT_APP_ID=<Tandem Bot app id> TANDEM_COMPANY_DOMAIN=<company domain> uv run python scripts/make_teams_app.py

Writes teams/tandem-teams-app.zip; upload it in Teams (Apps > Manage your apps > Upload an app) or the Teams admin
center. Raise "version" in teams/manifest.json to update an app that is already installed.
"""
from __future__ import annotations
import os
import re
import sys
import zipfile
from pathlib import Path

TEAMS = Path(__file__).resolve().parent.parent / "teams"
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
DOMAIN = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")


def build(bot_app_id: str, domain: str, out: Path = TEAMS / "tandem-teams-app.zip") -> Path:
    if not GUID.match(bot_app_id):
        raise ValueError("TANDEM_BOT_APP_ID must be the Tandem Bot app id (a GUID)")
    if not DOMAIN.match(domain):
        raise ValueError("TANDEM_COMPANY_DOMAIN must be a domain, e.g. contoso.com")
    manifest = (TEAMS / "manifest.json").read_text().replace("{{BOT_APP_ID}}", bot_app_id) \
        .replace("{{COMPANY_DOMAIN}}", domain)
    if "{{" in manifest:
        raise ValueError("manifest.json has a placeholder this script does not fill")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", manifest)
        for icon in ("color.png", "outline.png"):
            z.write(TEAMS / icon, icon)
    return out


if __name__ == "__main__":
    try:
        print(build(os.environ.get("TANDEM_BOT_APP_ID", ""), os.environ.get("TANDEM_COMPANY_DOMAIN", "")))
    except ValueError as err:
        sys.exit(str(err))
