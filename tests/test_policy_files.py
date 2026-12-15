# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""every Gateway write needs a recorded approval with the decision its rule allows.

Static check of policy/*.cedar against the tool catalogue in src/tandem/gateway.py. Cedar validation
itself runs at deploy (scripts/setup_agentcore.py, FAIL_ON_ANY_FINDINGS).
"""
import re
from pathlib import Path

from tandem import gateway

POLICY = Path(__file__).resolve().parent.parent / "policy"
APPROVAL = 'formerly within 15m AgentCore::Action::"Approvals___record_approval"::response'
TEMPORAL_QUOTA = 20  # per policy engine


def load() -> list[dict]:
    policies = []
    for path in sorted(POLICY.glob("*.cedar")):
        text = re.sub(r"//[^\n]*", "", path.read_text())
        head = re.split(r"\b(?:when|unless)\b", text, maxsplit=1)[0]
        single = re.search(r'action\s*==\s*AgentCore::Action::"([^"]+)"', head)
        listed = re.search(r"action\s+in\s*\[([^\]]*)\]", head)
        policies.append({
            "file": path.name, "text": text, "effect": text.split()[0],
            "actions": [single.group(1)] if single else re.findall(r'"([^"]+)"', listed.group(1)) if listed else None,
            "decision": (re.search(r'output\.decision:\s*"([^"]+)"', text) or [None, None])[1],
            "tool": (re.search(r'output\.tool:\s*"([^"]+)"', text) or [None, None])[1],
        })
    return policies


def test_each_write_has_a_permit_requiring_an_approval_with_the_matching_decision():
    permits = [p for p in load() if p["effect"] == "permit"]
    for tool in gateway.WRITE_TOOLS:
        mine = [p for p in permits if p["actions"] == [tool]]
        decisions = set(gateway.WRITE_RULES[tool]["decisions"])
        user = decisions - {"watch"}
        click_permits = [p for p in mine if p["tool"] == tool]
        assert len(click_permits) == 1, f"{tool}: one approval permit expected"
        named = click_permits[0]["decision"]
        if len(user) == 1:
            assert named == next(iter(user)), f"{tool}: permit must require decision {user}"
        else:  # click or auto: temporal predicates match equal fields only; the Approvals target checks the set
            assert named is None and "send" not in decisions, tool
        if "watch" in decisions:
            assert [p["decision"] for p in mine if p["tool"] is None] == ["watch"], f"{tool}: watch permit"
        assert len(mine) == 1 + ("watch" in decisions), f"{tool}: unexpected extra permit"


def test_no_permit_allows_a_write_without_a_recorded_approval():
    writes = set(gateway.WRITE_TOOLS)
    for p in load():
        assert "resource == AgentCore::Gateway::\"{{GATEWAY_ARN}}\"" in p["text"], p["file"]
        assert set(re.findall(r"\{\{(\w+)\}\}", p["text"])) <= {"GATEWAY_ARN", "TENANT_ID"}, p["file"]
        if p["effect"] != "permit":
            continue
        assert p["actions"], f"{p['file']}: a permit must name its actions"
        if writes & set(p["actions"]):
            (tool,) = p["actions"]
            assert APPROVAL in p["text"] and "output.approved: true" in p["text"], p["file"]
            assert f'!AgentCore::Action::"{tool}"::response' in p["text"] and "since within 15m" in p["text"], \
                f"{p['file']}: single use"


def test_reads_and_record_approval_are_the_only_untimed_permits():
    untimed = [p for p in load() if p["effect"] == "permit" and "when temporal" not in p["text"]]
    actions = sorted(a for p in untimed for a in p["actions"])
    assert actions == sorted([*gateway.READ_TOOLS, gateway.APPROVAL_TOOL])
    assert sum("when temporal" in p["text"] for p in load()) <= TEMPORAL_QUOTA
