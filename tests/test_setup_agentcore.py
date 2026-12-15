# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""scripts/setup_agentcore.py: per-target outbound credentials and a full run against fake
AWS clients (component happy path). Nothing here touches the network or AWS."""
from pathlib import Path

import boto3
import pytest
import yaml

from scripts import setup_agentcore as setup

ROOT = Path(__file__).resolve().parent.parent
PROVIDERS = {"microsoft": "arn:aws:bedrock-agentcore:us-east-1:111122223333:token-vault/default/oauth2credentialprovider/tandem-microsoft",
             "atlassian": "arn:aws:bedrock-agentcore:us-east-1:111122223333:token-vault/default/oauth2credentialprovider/tandem-atlassian"}
RETURN_URL = "https://relay.test/oauth/callback"
GATEWAY_ARN = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/tandem-gw"
TENANT = "99999999-0000-0000-0000-000000000000"
SPEC_TITLES = sorted(yaml.safe_load(p.read_text())["info"]["title"] for p in (ROOT / "gateway" / "openapi").glob("*.yaml"))
POLICY_NAMES = sorted("tandem_" + p.stem.replace("-", "_") for p in (ROOT / "policy").glob("*.cedar")
                      if "web-search" not in p.stem)  # web search policies only on stacks with the Web target


def oauth(target: str, mode: str) -> dict:
    return setup.credential(target, PROVIDERS, mode, RETURN_URL)["credentialProvider"]["oauthCredentialProvider"]


@pytest.mark.parametrize("mode", ["user-jwt", "sigv4"])
def test_jira_target_uses_the_atlassian_provider_with_authorization_code(mode):
    jira = oauth("JiraIssues", mode)
    assert jira["providerArn"] == PROVIDERS["atlassian"]
    assert jira["grantType"] == "AUTHORIZATION_CODE"
    assert jira["defaultReturnUrl"] == RETURN_URL
    assert "offline_access" in jira["scopes"]


def test_graph_targets_use_on_behalf_of_in_user_jwt_mode_and_authorization_code_in_sigv4():
    for target in [t for t in SPEC_TITLES if t.startswith("Graph")]:
        obo = oauth(target, "user-jwt")
        assert obo["providerArn"] == PROVIDERS["microsoft"] and obo["grantType"] == "TOKEN_EXCHANGE", target
        assert "defaultReturnUrl" not in obo
        assert obo["scopes"] and all(s.startswith("https://graph.microsoft.com/") for s in obo["scopes"])
        code = oauth(target, "sigv4")
        assert code["providerArn"] == PROVIDERS["microsoft"] and code["grantType"] == "AUTHORIZATION_CODE", target
        assert code["defaultReturnUrl"] == RETURN_URL


class FakeControl:
    """The bedrock-agentcore-control calls the script makes. One target already exists."""

    def __init__(self, reject=()):
        self.writes: list[tuple[str, dict]] = []
        self.policies: dict[str, dict] = {}  # name -> listing; created ones settle at once (ACTIVE or CREATE_FAILED)
        self.reject = set(reject)

    def get_oauth2_credential_provider(self, name):
        return {"credentialProviderArn": PROVIDERS["microsoft" if "microsoft" in name else "atlassian"]}

    def list_gateway_targets(self, gatewayIdentifier, **_):
        assert gatewayIdentifier == "gw-1"
        return {"items": [{"name": "GraphMail", "targetId": "t-mail"}]}

    def create_gateway_target(self, **request):
        self.writes.append(("create_target", request))
        return {"targetId": f"t-{request['name']}"}

    def update_gateway_target(self, **request):
        self.writes.append(("update_target", request))

    def get_gateway_target(self, gatewayIdentifier, targetId):
        return {"status": "CREATE_PENDING_AUTH" if targetId == "t-JiraIssues" else "READY"}

    def list_policies(self, policyEngineId, **_):
        assert policyEngineId == "pe-1"
        return {"policies": list(self.policies.values())}

    def create_policy(self, **request):
        self.writes.append(("create_policy", request))
        name = request["name"]
        self.policies[name] = {"name": name, "policyId": f"id-{name}",
                               "status": "CREATE_FAILED" if name in self.reject else "ACTIVE"}

    def get_policy(self, policyEngineId, policyId):
        return {"statusReasons": ["Overly Permissive: test"]}

    def update_policy(self, **request):
        self.writes.append(("update_policy", request))


class FakeCloudFormation:
    def describe_stacks(self, StackName):
        assert StackName == "Tandem"
        outputs = {"GatewayId": "gw-1", "GatewayArn": GATEWAY_ARN, "PolicyEngineId": "pe-1",
                   "CallbackUrl": RETURN_URL, "PolicyMode": "ENFORCE",
                   "AgentRuntimeArn": "arn:aws:bedrock-agentcore:us-east-1:1:runtime/tandem_agent-abc"}
        return {"Stacks": [{"Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in outputs.items()]}]}


class FakeLogs:
    def __init__(self):
        self.retention = []

    def put_retention_policy(self, logGroupName, retentionInDays):
        self.retention.append((logGroupName, retentionInDays))


@pytest.fixture
def aws(monkeypatch):
    control = FakeControl()
    logs = FakeLogs()
    control.logs = logs
    clients = {"bedrock-agentcore-control": control, "cloudformation": FakeCloudFormation(), "logs": logs}

    def client(name, region_name=None):
        assert region_name == "us-east-1"
        return clients[name]

    monkeypatch.setattr(boto3, "client", client)
    monkeypatch.setenv("TANDEM_JIRA_CLOUD_ID", "cloud-1")
    monkeypatch.setenv("TANDEM_TENANT_ID", TENANT)
    monkeypatch.delenv("TANDEM_IDENTITY_MODE", raising=False)
    return control


def test_dry_run_lists_every_target_and_policy_and_writes_nothing(aws, capsys):
    setup.main(["--dry-run"])
    out = capsys.readouterr().out
    assert aws.writes == []
    for title in SPEC_TITLES:
        verb = "update" if title == "GraphMail" else "create"
        assert f"{verb} target {title}\n" in out
    for name in POLICY_NAMES:
        assert f"create policy {name} (ACTIVE)\n" in out


def test_run_builds_the_expected_targets_and_policies(aws):  # component happy path
    setup.main([])
    assert aws.logs.retention == [("/aws/bedrock-agentcore/runtimes/tandem_agent-abc-DEFAULT", 30)]
    targets = {req["name"]: (verb, req) for verb, req in aws.writes if verb.endswith("_target")}
    assert sorted(targets) == SPEC_TITLES
    assert targets["GraphMail"][0] == "update_target" and targets["GraphMail"][1]["targetId"] == "t-mail"
    for name, (_, req) in targets.items():
        spec = req["targetConfiguration"]["mcp"]["openApiSchema"]["inlinePayload"]
        assert yaml.safe_load(spec)["info"]["title"] == name and "{{" not in spec
        (cred,) = req["credentialProviderConfigurations"]
        grant = cred["credentialProvider"]["oauthCredentialProvider"]["grantType"]
        assert grant == ("TOKEN_EXCHANGE" if name.startswith("Graph") else "AUTHORIZATION_CODE"), name
    assert "cloud-1" in targets["JiraIssues"][1]["targetConfiguration"]["mcp"]["openApiSchema"]["inlinePayload"]
    policies = {req["name"]: req for verb, req in aws.writes if verb == "create_policy"}
    assert sorted(policies) == POLICY_NAMES
    for req in policies.values():
        (language, body), = req["definition"].items()
        statement = body["statement"]
        assert language == ("policy" if "when temporal" in statement or "when guardrails" in statement else "cedar")
        assert "{{" not in statement
        lenient = statement.startswith("// validation: IGNORE_ALL_FINDINGS (")
        assert req["validationMode"] == ("IGNORE_ALL_FINDINGS" if lenient else "FAIL_ON_ANY_FINDINGS")
        assert req["enforcementMode"] == "ACTIVE"
    assert TENANT in policies["tandem_p0_tenant"]["definition"]["cedar"]["statement"]
    assert "policy" in policies["tandem_p3_create_reply_draft"]["definition"]
    lenient = {name for name, req in policies.items() if req["validationMode"] == "IGNORE_ALL_FINDINGS"}
    assert lenient == {"tandem_p0_tenant", "tandem_p2_record_approval", "tandem_p5_guardrails", "tandem_p5_guardrails_channel"}
    # policies only after the targets: Policy validates tool names against READY targets
    kinds = [verb for verb, _ in aws.writes]
    assert max(i for i, k in enumerate(kinds) if k.endswith("_target")) < kinds.index("create_policy")


def test_without_jira_cloud_id_graph_targets_and_policies_still_go_in(aws, monkeypatch):
    monkeypatch.delenv("TANDEM_JIRA_CLOUD_ID")
    setup.main([])
    written = [req for _, req in aws.writes]
    assert "JiraIssues" not in {r["name"] for r in written if "targetConfiguration" in r}
    statements = {r.get("name"): next(iter(r["definition"].values()))["statement"] for r in written if "definition" in r}
    assert statements and all("JiraIssues" not in s for s in statements.values())
    assert "tandem_p3_create_issue" not in statements
    assert '"GraphTeams___listJoinedTeams"\n  ]' in statements["tandem_p1_reads"]  # trailing comma removed


def test_no_spec_has_a_key_without_a_value():  # an unquoted comma in a {flow} map makes one; the Gateway rejects it
    def stray(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                if v is None and path[-1] != "paths":
                    yield f"{path}: {k!r}"
                yield from stray(v, path + [k])
        elif isinstance(node, list):
            for item in node:
                yield from stray(item, path)
    found = [s for p in sorted((setup.ROOT / "gateway" / "openapi").glob("*.yaml"))
             for s in stray(yaml.safe_load(p.read_text()), [p.name])]
    assert found == []


def test_web_search_policies_only_when_the_stack_has_the_web_target():
    off = {name for name, _ in setup.policy_files(GATEWAY_ARN, TENANT, web_search=False)}
    on = dict(setup.policy_files(GATEWAY_ARN, TENANT, web_search=True))
    assert not {n for n in off if "web_search" in n}
    assert {"tandem_p1_web_search", "tandem_p5_web_search_sensitive"} <= set(on)
    forbid = on["tandem_p5_web_search_sensitive"]
    assert forbid.startswith("// validation: IGNORE_ALL_FINDINGS (") and "when guardrails" in forbid
    assert "US_SOCIAL_SECURITY_NUMBER" in forbid and "context.input.query" in forbid and '"NAME"' not in forbid


def test_a_rejected_policy_stops_setup_with_its_reason(aws, capsys):  # seen live: p1_web_search CREATE_FAILED
    aws.reject.add(setup.POLICY_PREFIX + "p1_reads")
    with pytest.raises(SystemExit, match="rejected"):
        setup.main([])
    assert "Overly Permissive" in capsys.readouterr().out
