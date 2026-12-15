# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""the curated Gateway specs hold exactly the catalogued operations, no DELETE,
and no path into another user's mailbox, calendar or drive."""
import re
from pathlib import Path

import yaml

from tandem import gateway, propose

SPECS = Path(__file__).resolve().parent.parent / "gateway" / "openapi"
# The catalogue, written out here on purpose so a change to the specs or the catalogue alone fails.
CATALOGUE_SPEC = {
    "GraphMail": {"listMessages", "listConversationMessages", "getMessage", "getMailboxSettings",
                  "createReplyDraft", "replyToMessage", "sendApprovalMail", "forwardMessage", "moveMessage", "updateMessage"},
    "GraphCalendar": {"findMeetingTimes", "getSchedule", "createEvent"},
    "GraphPeople": {"searchPeople", "searchUsers"},
    "GraphTeams": {"listChats", "listChatMessages", "listJoinedTeams", "listChannels",
                   "postChatMessage", "postChannelMessage", "getChat", "getChannel"},
    "GraphSearch": {"searchQuery"},
    "GraphFiles": {"getDriveItem", "searchDrive", "createUploadSession"},
    "JiraIssues": {"getMyself", "searchIssues", "getIssue", "getTransitions", "getCreateMeta",
                   "createIssue", "addComment", "transitionIssue"},
}
METHODS = {"get", "put", "post", "delete", "patch", "head", "options", "trace"}


def load_specs() -> dict[str, dict]:
    specs = {}
    for path in sorted(SPECS.glob("*.yaml")):
        spec = yaml.safe_load(path.read_text())
        assert spec["openapi"].startswith("3."), path.name
        specs[spec["info"]["title"]] = spec
    return specs


def operations(spec: dict):
    for path, item in spec["paths"].items():
        for method, op in item.items():
            if method in METHODS:
                yield path, method, op


def test_every_spec_parses_and_ids_match_ra_section_5_exactly():
    specs = load_specs()
    assert set(specs) == set(CATALOGUE_SPEC)
    for title, spec in specs.items():
        ids = [op["operationId"] for _, _, op in operations(spec)]
        assert len(ids) == len(set(ids)), f"{title}: duplicate operationId"
        assert set(ids) == CATALOGUE_SPEC[title], title
    assert {t: set(ops) for t, ops in gateway.CATALOGUE.items()} == CATALOGUE_SPEC


MODEL_NAME = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")  # Claude on Bedrock tool input property names


def input_names(op: dict) -> list[str]:
    """What Gateway turns into tool input properties: parameters and top-level body properties."""
    names = [p["name"] for p in op.get("parameters", [])]
    for media in op.get("requestBody", {}).get("content", {}).values():
        names += list(media.get("schema", {}).get("properties", {}))
    return names


def test_every_model_facing_input_name_matches_the_model_name_pattern():
    model_ops = 0
    for title, spec in load_specs().items():
        for path, _, op in operations(spec):
            if gateway.CATALOGUE[title][op["operationId"]] != "R":
                continue
            model_ops += 1
            for name in input_names(op):
                assert MODEL_NAME.match(name), f"{title} {op['operationId']}: input {name!r} reaches the model"
    connector_reads = sum(kind == "R" for ops in gateway.CONNECTORS.values() for kind in ops.values())
    assert model_ops + connector_reads == len(gateway.MODEL_READ_TOOLS)  # connectors have no OpenAPI spec
    for agent_tool in propose.TOOLS:  # the agent's own tools reach the model too
        for name in agent_tool.tool_spec["inputSchema"]["json"]["properties"]:
            assert MODEL_NAME.match(name), f"{agent_tool.tool_name}: {name!r}"


def test_dollar_parameters_are_only_on_code_only_reads():
    for title, spec in load_specs().items():
        for _, _, op in operations(spec):
            if any(n.startswith("$") for n in input_names(op)):
                assert gateway.CATALOGUE[title][op["operationId"]] == "C", f"{title} {op['operationId']}"
    assert set(gateway.CODE_READ_TOOLS) <= set(gateway.MODEL_TOOL_FILTERS["rejected"])


def test_no_delete_and_no_other_users_paths():
    for title, spec in load_specs().items():
        for path, method, _ in operations(spec):
            assert method != "delete", f"{title} {path}"
            assert not path.startswith("/users/"), f"{title} {path}: another user's mailbox, calendar or drive"
            if title.startswith("Graph") and not path.startswith(("/me", "/users")):
                assert path.startswith(("/chats/", "/teams/", "/search/")), f"{title} {path}: use /me"


def test_search_takes_one_request_with_one_entity_type():  # seen live: Graph v1.0 rejects mixes and multiple requests
    import yaml
    from pathlib import Path
    spec = yaml.safe_load((Path(__file__).resolve().parent.parent / "gateway/openapi/graph-search.yaml").read_text())
    requests = spec["paths"]["/search/query"]["post"]["requestBody"]["content"]["application/json"]["schema"][
        "properties"]["requests"]
    assert requests["maxItems"] == 1 and requests["items"]["properties"]["entityTypes"]["maxItems"] == 1
