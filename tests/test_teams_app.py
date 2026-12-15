# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import json
import struct
import zipfile

import pytest

from scripts import make_teams_app


def test_the_package_has_this_environments_bot_id_and_both_icons(tmp_path):
    out = make_teams_app.build("11111111-2222-3333-4444-555555555555", "contoso.com", tmp_path / "app.zip")
    with zipfile.ZipFile(out) as z:
        assert sorted(z.namelist()) == ["color.png", "manifest.json", "outline.png"]
        manifest = json.loads(z.read("manifest.json"))
        sizes = {name: struct.unpack(">II", z.read(name)[16:24]) for name in ("color.png", "outline.png")}
    assert manifest["id"] == manifest["bots"][0]["botId"] == "11111111-2222-3333-4444-555555555555"
    assert manifest["developer"]["websiteUrl"] == "https://contoso.com"
    assert sizes == {"color.png": (192, 192), "outline.png": (32, 32)}  # sizes Teams requires


@pytest.mark.parametrize("bot,domain", [("", "contoso.com"), ("not-a-guid", "contoso.com"),
                                        ("11111111-2222-3333-4444-555555555555", "")])
def test_missing_or_wrong_values_are_refused(tmp_path, bot, domain):
    with pytest.raises(ValueError):
        make_teams_app.build(bot, domain, tmp_path / "app.zip")
