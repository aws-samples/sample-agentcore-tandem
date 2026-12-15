# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""docs/adding-a-tool.md names the four steps of a new capability, in order, and its worked
example points at code that exists."""
import re
from pathlib import Path

from tandem import gateway

GUIDE = next(p for p in (Path(__file__).resolve().parents[1] / "docs" / "adding-a-tool.md",) if p.is_file()).read_text()
STEPS = [("OpenAPI operation", "gateway/openapi/"), ("Policy permit", "policy/"),
         ("`propose_*` function", "src/tandem/propose.py"), ("Card template", "src/tandem/cards.py")]


def test_guide_names_the_openapi_policy_propose_and_card_steps_in_order():
    rows = [line for line in GUIDE.splitlines() if line.startswith("| ") and "---" not in line][1:]
    assert [(row.split("|")[1].strip(), row.split("|")[2].strip().strip("`")) for row in rows[:4]] == [
        (piece, where) for piece, where in [("OpenAPI operation", "gateway/openapi/<target>.yaml"),
                                            ("Policy permit", "policy/*.cedar"),
                                            ("`propose_*` function", "src/tandem/propose.py"),
                                            ("Card template", "src/tandem/cards.py")]]
    headings = re.findall(r"^### (\d)\. (.+)$", GUIDE, flags=re.M)
    assert [n for n, _ in headings[:4]] == ["1", "2", "3", "4"]
    for (_, heading), keyword in zip(headings, ["read operation", "Permit", "propose_*", "card template"]):
        assert keyword.lower() in heading.lower(), heading
    for _, where in STEPS:
        assert where in GUIDE


def test_worked_example_uses_real_write_tools_and_policy_files():
    root = Path(__file__).resolve().parent.parent
    for tool in set(re.findall(r"\b(\w+___\w+)\b", GUIDE)) - {"GraphTodo___listTaskLists", "GraphTodo___createTask", "<Target>___<operationId>"}:
        assert tool in {*gateway.READ_TOOLS, *gateway.WRITE_TOOLS, gateway.APPROVAL_TOOL}, tool
    for cedar in re.findall(r"`(policy/[\w-]+\.cedar)`", GUIDE):
        assert (root / cedar).is_file(), cedar
