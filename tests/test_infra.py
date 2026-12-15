# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""the synthesized CDK stack.

Synthesizes infra/app.py in-process. Asset bundling and staging are turned off, so no Docker,
no uv bundling, no network and no AWS account are needed.
"""
import os
import re
import runpy
from pathlib import Path

import pytest

os.environ.setdefault("JSII_SILENCE_WARNING_DEPRECATED_NODE_VERSION", "1")
cdk = pytest.importorskip("aws_cdk", reason="aws-cdk-lib is not installed in the test environment")
from aws_cdk.assertions import Template  # noqa: E402

INFRA = Path(__file__).resolve().parent.parent / "infra"
MODEL = "us.anthropic.claude-sonnet-4-5-20250929-v1:0"
CONTEXT = {"aws:cdk:bundling-stacks": [], "aws:cdk:disable-asset-staging": True,
           "botAppId": "11111111-2222-3333-4444-555555555555", "vpcBotAppId": "11111111-2222-3333-4444-555555555555",
           "approverDomain": "contoso.test", "tenantId": "99999999-0000-0000-0000-000000000000",
           "tandemApiAudience": "api://c0c0a11e-0000-4000-8000-00000000a0a0", "allowedServiceHosts": "smba.trafficmanager.net",
           "jiraCloudId": "cloud-1", "jiraSiteUrl": "https://contoso-test.atlassian.net", "modelId": MODEL,
           "sharepointTenant": "contoso"}
FUNCTIONS = {"tandem-relay", "tandem-approvals", "tandem-jobs"}
SECRET_KEY = re.compile(r"secret|password|token|private.?key|client.?secret", re.I)
SECRET_VALUE = re.compile(r"-----BEGIN|AKIA[0-9A-Z]{16}|\b[A-Za-z0-9~_.-]{3}8Q~[A-Za-z0-9~_.-]{30,}")


@pytest.fixture(scope="module")
def stack():
    """Run the real infra/app.py with a test App (fixed context, output under infra/cdk.out)."""
    real_app = cdk.App
    mp = pytest.MonkeyPatch()
    mp.syspath_prepend(str(INFRA))
    mp.setenv("CDK_DEFAULT_ACCOUNT", "123456789012")
    mp.setattr(cdk, "App", lambda: real_app(context=CONTEXT, outdir=str(INFRA / "cdk.out")))
    try:
        app = runpy.run_path(str(INFRA / "app.py"))["app"]
    finally:
        mp.undo()
    return app.node.find_child("Tandem")


@pytest.fixture(scope="module")
def resources(stack):
    return Template.from_stack(stack).to_json()["Resources"]


def of_type(resources, kind):
    return {k: v for k, v in resources.items() if v["Type"] == kind}


def render(node) -> str:
    """A template value as text: Fn::Join is joined, Ref and Fn::GetAtt become ${...}."""
    if isinstance(node, str):
        return node
    if isinstance(node, dict) and "Fn::Join" in node:
        sep, parts = node["Fn::Join"]
        return sep.join(render(p) for p in parts)
    if isinstance(node, dict) and "Ref" in node:
        return "${" + node["Ref"] + "}"
    if isinstance(node, dict) and "Fn::GetAtt" in node:
        return "${" + ".".join(node["Fn::GetAtt"]) + "}"
    return str(node)


def statements(resources):
    """(role logical id, actions, resources as text, condition) for every IAM policy statement."""
    for policy in of_type(resources, "AWS::IAM::Policy").values():
        roles = [r["Ref"] for r in policy["Properties"].get("Roles", [])]
        for s in policy["Properties"]["PolicyDocument"]["Statement"]:
            actions = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
            targets = s["Resource"] if isinstance(s["Resource"], list) else [s["Resource"]]
            for role in roles:
                yield role, actions, [render(t) for t in targets], s.get("Condition")


def role_of(resources, function_name):
    fn = next(v for v in of_type(resources, "AWS::Lambda::Function").values()
              if v["Properties"].get("FunctionName") == function_name)
    return fn["Properties"]["Role"]["Fn::GetAtt"][0]


def literal_strings(node, path=""):
    """Every literal string in a template subtree, with its property path. Intrinsics (Ref, Fn::*) are skipped."""
    if isinstance(node, str):
        yield path, node
    elif isinstance(node, dict):
        for key, value in node.items():
            if key != "Ref" and not key.startswith("Fn::"):
                yield from literal_strings(value, f"{path}.{key}")
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from literal_strings(value, f"{path}[{i}]")


def test_stack_is_in_us_east_1(stack):
    assert stack.region == "us-east-1"


def test_only_public_surface_is_a_rest_api_with_waf(resources):
    assert not [v for v in resources.values() if v["Type"].startswith("AWS::ApiGatewayV2::")], "no HTTP API"
    (api_id,) = of_type(resources, "AWS::ApiGateway::RestApi")
    paths = {}
    for rid, res in of_type(resources, "AWS::ApiGateway::Resource").items():
        paths[rid] = res["Properties"]
    def full_path(rid):
        props = paths[rid]
        parent = props["ParentId"]
        prefix = "" if "Fn::GetAtt" in parent else full_path(parent["Ref"])
        return f"{prefix}/{props['PathPart']}"
    routes = {(m["Properties"]["HttpMethod"], full_path(m["Properties"]["ResourceId"]["Ref"]))
              for m in of_type(resources, "AWS::ApiGateway::Method").values()}
    assert routes == {("POST", "/api/messages"), ("GET", "/oauth/callback"), ("GET", "/web"),  # Teams, sign-in
                      ("GET", "/web/static/{file}"), ("POST", "/web/chat"), ("GET", "/web/result"),  # web chat
                      ("GET", "/web/history"), ("POST", "/web/new"),  # history after a refresh, "New chat"
                      ("GET", "/web/chats"), ("POST", "/web/open"),  # Earlier chats
                      ("GET", "/web/approval"), ("POST", "/web/approval")}  # the Jira approval page
    (assoc,) = of_type(resources, "AWS::WAFv2::WebACLAssociation").values()
    assert render(assoc["Properties"]["ResourceArn"]) == \
        f"arn:aws:apigateway:us-east-1::/restapis/${{{api_id}}}/stages/prod"
    (acl,) = of_type(resources, "AWS::WAFv2::WebACL").values()
    rules = acl["Properties"]["Rules"]
    assert any("RateBasedStatement" in r["Statement"] for r in rules)
    assert {r["Statement"].get("ManagedRuleGroupStatement", {}).get("Name") for r in rules} >= {
        "AWSManagedRulesCommonRuleSet", "AWSManagedRulesKnownBadInputsRuleSet", "AWSManagedRulesAmazonIpReputationList"}


def test_no_lambda_beyond_relay_approvals_and_jobs(resources):
    names = [v["Properties"].get("FunctionName") for v in of_type(resources, "AWS::Lambda::Function").values()]
    assert sorted(names) == sorted(FUNCTIONS)


def test_kms_sign_only_for_the_relay_role(resources):
    relay = role_of(resources, "tandem-relay")
    signers = {role for role, actions, _, _ in statements(resources)
               if any(a in ("kms:Sign", "kms:*", "*") for a in actions)}
    assert signers == {relay}


def test_model_access_only_through_the_us_profile_in_three_regions(resources):
    profile = f"arn:aws:bedrock:us-east-1:123456789012:inference-profile/{MODEL}"
    base = MODEL.split(".", 1)[1]
    allowed_models = {f"arn:aws:bedrock:{r}::foundation-model/{base}" for r in ("us-east-1", "us-east-2", "us-west-2")}
    seen = set()
    for role, actions, targets, condition in statements(resources):
        if not any(a.startswith("bedrock:InvokeModel") or a in ("bedrock:*", "*") for a in actions):
            continue
        assert all(a in ("bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream") for a in actions)
        if targets == [profile]:
            seen.add("profile")
        else:
            assert set(targets) == allowed_models, targets
            assert condition == {"StringEquals": {"bedrock:InferenceProfileArn": profile}}
            seen.add("models")
    assert seen == {"profile", "models"}


def test_agent_role_cannot_fetch_user_tokens_or_sign(resources):
    runtime = next(iter(of_type(resources, "AWS::BedrockAgentCore::Runtime").values()))["Properties"]
    agent = runtime["RoleArn"]["Fn::GetAtt"][0]
    granted = {a for role, actions, _, _ in statements(resources) if role == agent for a in actions}
    assert not granted & {"bedrock-agentcore:GetWorkloadAccessTokenForUserId", "kms:Sign", "*",
                          "bedrock-agentcore:GetWorkloadAccessTokenForJWT", "bedrock-agentcore:GetResourceOauth2Token"}
    assert "CustomJWTAuthorizer" in runtime["AuthorizerConfiguration"]
    gateway = next(iter(of_type(resources, "AWS::BedrockAgentCore::Gateway").values()))["Properties"]
    assert gateway["AuthorizerType"] == "CUSTOM_JWT" and gateway["PolicyEngineConfiguration"]["Mode"] == "ENFORCE"


def test_gateway_role_can_read_and_evaluate_its_policy_engine(resources):  # first deploy failed without this
    gateway = next(iter(of_type(resources, "AWS::BedrockAgentCore::Gateway").values()))["Properties"]
    role = gateway["RoleArn"]["Fn::GetAtt"][0]
    granted = {a for r, actions, _, _ in statements(resources) if r == role for a in actions}
    assert {"bedrock-agentcore:GetPolicyEngine", "bedrock-agentcore:AuthorizeAction",
            "bedrock-agentcore:PartiallyAuthorizeActions"} <= granted


def test_runtime_uses_direct_code_deploy_without_a_container(resources):  # deploy without Docker
    runtime = next(iter(of_type(resources, "AWS::BedrockAgentCore::Runtime").values()))["Properties"]
    code = runtime["AgentRuntimeArtifact"]["CodeConfiguration"]
    assert code["Runtime"] == "PYTHON_3_13" and code["EntryPoint"] == ["main.py"]
    assert "ContainerConfiguration" not in runtime["AgentRuntimeArtifact"]
    assert not of_type(resources, "AWS::ECR::Repository")


def test_no_literal_secret_in_lambda_env_or_resource_properties(resources):
    functions = of_type(resources, "AWS::Lambda::Function")
    for name, fn in functions.items():
        env = fn["Properties"].get("Environment", {}).get("Variables", {})
        if fn["Properties"]["FunctionName"] in ("tandem-relay", "tandem-jobs"):
            assert isinstance(env["TANDEM_BOT_SECRET_ARN"], dict), f"{name}: secret ARN must be a reference"
        for key, value in env.items():
            assert not (SECRET_KEY.search(key) and not key.endswith("_ARN")), f"{name}: env var {key} holds a secret"
            assert not (isinstance(value, str) and SECRET_VALUE.search(value)), f"{name}: {key} looks like a secret"
    secrets = of_type(resources, "AWS::SecretsManager::Secret").values()
    assert secrets and all("SecretString" not in s["Properties"] for s in secrets)
    for name, resource in resources.items():
        for path, value in literal_strings(resource.get("Properties", {})):
            assert not SECRET_VALUE.search(value), f"{name}{path} holds a literal secret"
            # CustomClaims entries name a JWT claim and its type ("InboundTokenClaim..."), never a secret value
            if SECRET_KEY.search(path.rsplit(".", 1)[-1]) and not path.endswith(("Name", "Description", "Arn")) \
                    and ".CustomClaims[" not in path:
                pytest.fail(f"{name}{path} is a secret-named property with a literal value: {value[:20]}")


def test_runtime_and_gateway_accept_the_v2_token_audience(resources):
    # Entra v2 access tokens carry the API client id (no api:// prefix) as aud; rejecting it locks every user out.
    found = [*of_type(resources, "AWS::BedrockAgentCore::Gateway").values(),
             *of_type(resources, "AWS::BedrockAgentCore::Runtime").values()]
    assert len(found) == 2
    for res in found:
        jwt_auth = res["Properties"]["AuthorizerConfiguration"]["CustomJWTAuthorizer"]
        assert jwt_auth["AllowedAudience"] == ["api://c0c0a11e-0000-4000-8000-00000000a0a0", "c0c0a11e-0000-4000-8000-00000000a0a0"]
        # F-1: only tokens issued to the Tandem API app (azp), not tokens another app gets for the same audience
        assert jwt_auth["CustomClaims"] == [{
            "InboundTokenClaimName": "azp", "InboundTokenClaimValueType": "STRING",
            "AuthorizingClaimMatchValue": {"ClaimMatchOperator": "EQUALS", "ClaimMatchValue": {
                "MatchValueString": "c0c0a11e-0000-4000-8000-00000000a0a0"}}}]


def test_waf_keeps_no_request_samples(resources):  # F-1: samples hold header values, bearer tokens included
    (acl,) = of_type(resources, "AWS::WAFv2::WebACL").values()
    configs = [acl["Properties"]["VisibilityConfig"], *(r["VisibilityConfig"] for r in acl["Properties"]["Rules"])]
    assert len(configs) == 5 and all(c["SampledRequestsEnabled"] is False and c["CloudWatchMetricsEnabled"]
                                     for c in configs)


def test_runtime_server_listens_beyond_loopback(resources):
    (runtime,) = of_type(resources, "AWS::BedrockAgentCore::Runtime").values()
    assert runtime["Properties"]["EnvironmentVariables"]["DOCKER_CONTAINER"] == "1"


def test_gateway_role_can_do_the_on_behalf_of_exchange(resources):  # live Outlook read failed without ForJWT
    gateway = next(iter(of_type(resources, "AWS::BedrockAgentCore::Gateway").values()))["Properties"]
    role = gateway["RoleArn"]["Fn::GetAtt"][0]
    granted = {a for r, actions, _, _ in statements(resources) if r == role for a in actions}
    assert {"bedrock-agentcore:GetWorkloadAccessTokenForJWT", "bedrock-agentcore:GetResourceOauth2Token"} <= granted
    assert "bedrock-agentcore:GetWorkloadAccessTokenForUserId" not in granted  # only the relay asserts a user id


def test_aws_traffic_stays_private_with_one_exit(resources):
    of = lambda kind: [r["Properties"] for r in resources.values() if r["Type"] == kind]  # noqa: E731
    services = {render(p["ServiceName"]).rsplit(".", 1)[-1] if "gateway" not in render(p["ServiceName"])
                else "gateway" for p in of("AWS::EC2::VPCEndpoint")}
    assert {"bedrock-agentcore", "gateway", "bedrock-runtime", "kms", "secretsmanager", "dynamodb", "s3"} <= services
    assert len(of("AWS::EC2::NatGateway")) == 1
    (runtime,) = of("AWS::BedrockAgentCore::Runtime")
    assert runtime["NetworkConfiguration"]["NetworkMode"] == "VPC"
    assert all("VpcConfig" in fn for fn in of("AWS::Lambda::Function"))
    (rules,) = of("AWS::Route53Resolver::FirewallRuleGroup")
    assert [r["Action"] for r in rules["FirewallRules"]] == ["ALLOW", "BLOCK"]  # enforced by default
    (allowed,) = [r["Properties"]["Domains"] for r in resources.values()
                  if r["Type"] == "AWS::Route53Resolver::FirewallDomainList" and "*" not in r["Properties"]["Domains"]]
    assert not any("sharepoint" in d and d.startswith("*") for d in allowed)
    assert rules["FirewallRules"][0]["FirewallDomainRedirectionAction"] == "TRUST_REDIRECTION_DOMAIN"  # CNAME chains
    (sg,) = [p for p in of("AWS::EC2::SecurityGroup") if "HTTPS out only" in p["GroupDescription"]]
    assert [(e["IpProtocol"], e["FromPort"]) for e in sg["SecurityGroupEgress"]] == [("tcp", 443)]


def test_dns_block_mode_answers_nxdomain():  # BLOCK after a clean ALERT run (copy, 2026-11-19)
    import aws_cdk as cdk
    from tandem_stack import TandemStack
    app = cdk.App(context={**CONTEXT, "dnsFirewallAction": "BLOCK"}, outdir=str(INFRA / "cdk.out" / "block-test"))
    stack = TandemStack(app, "BlockTest", suffix="bt",
                      env=cdk.Environment(account="123456789012", region="us-east-1"))
    rules = [r for r in Template.from_stack(stack).to_json()["Resources"].values()
             if r["Type"] == "AWS::Route53Resolver::FirewallRuleGroup"][0]["Properties"]["FirewallRules"]
    assert (rules[1]["Action"], rules[1]["BlockResponse"]) == ("BLOCK", "NXDOMAIN")


def test_agent_role_can_describe_the_memory_key(resources):  # Memory retrieval failed with AccessDenied on DescribeKey
    runtime = next(iter(of_type(resources, "AWS::BedrockAgentCore::Runtime").values()))["Properties"]
    agent = runtime["RoleArn"]["Fn::GetAtt"][0]
    granted = {a for role, actions, _, _ in statements(resources) if role == agent for a in actions}
    assert {"kms:DescribeKey", "kms:Decrypt", "kms:GenerateDataKey*"} <= granted


def test_web_chat_routes(resources):
    paths = {r["Properties"]["PathPart"] for r in resources.values() if r["Type"] == "AWS::ApiGateway::Resource"}
    assert {"web", "static", "{file}", "chat", "result"} <= paths


def test_web_search_connector(resources):  # AgentCore Web Search connector
    (web,) = [r["Properties"] for r in resources.values() if r["Type"] == "AWS::BedrockAgentCore::GatewayTarget"
              and "Connector" in r["Properties"]["TargetConfiguration"]["Mcp"]]
    assert web["Name"] == "Web" and web["TargetConfiguration"]["Mcp"]["Connector"]["Source"]["ConnectorId"] == "web-search"
    assert "bedrock-agentcore:InvokeWebSearch" in {a for _, actions, _, _ in statements(resources) for a in actions}


def test_relay_async_failures_land_in_an_encrypted_queue_with_an_alarm(resources):
    (config,) = of_type(resources, "AWS::Lambda::EventInvokeConfig").values()
    props = config["Properties"]
    assert props["MaximumRetryAttempts"] == 0  # a retry could send a reply twice
    queue_ref = props["DestinationConfig"]["OnFailure"]["Destination"]["Fn::GetAtt"][0]
    queue = resources[queue_ref]
    assert queue["Type"] == "AWS::SQS::Queue" and "KmsMasterKeyId" in queue["Properties"]
    (alarm,) = [a["Properties"] for a in of_type(resources, "AWS::CloudWatch::Alarm").values()
                if a["Properties"].get("MetricName") == "ApproximateNumberOfMessagesVisible"]
    assert alarm["Dimensions"][0]["Value"]["Fn::GetAtt"][0] == queue_ref
    assert alarm["Threshold"] == 1 and alarm["AlarmActions"]
    (topic,) = of_type(resources, "AWS::SNS::Topic").values()
    assert "KmsMasterKeyId" in topic["Properties"]


def test_the_signing_key_policy_lets_only_the_relay_sign(resources):  # admins could forge approvals
    (key,) = [r for r in of_type(resources, "AWS::KMS::Key").values() if r["Properties"].get("KeyUsage") == "SIGN_VERIFY"]
    denies = [st for st in key["Properties"]["KeyPolicy"]["Statement"] if st["Effect"] == "Deny"]
    (deny,) = denies
    assert deny["Action"] == "kms:Sign" and deny["Principal"] == {"AWS": "*"}
    relay_role = role_of(resources, "tandem-relay")
    assert deny["Condition"]["ArnNotEquals"]["aws:PrincipalArn"] == {"Fn::GetAtt": [relay_role, "Arn"]}


def test_the_relay_may_only_read_chat_history(resources):  # web chat history after a refresh
    relay = role_of(resources, "tandem-relay")
    granted = {a for role, actions, _, _ in statements(resources) if role == relay for a in actions}
    memory_actions = {a for a in granted if a.startswith("bedrock-agentcore:") and "Event" in a}
    assert memory_actions == {"bedrock-agentcore:ListEvents"}


@pytest.mark.parametrize("key,value", [("tenantId", "REPLACE_WITH_TENANT_ID"), ("vpcBotAppId", ""),
                                       ("tandemApiAudience", "api://REPLACE_WITH_TANDEM_API_APP_ID"), ("approverDomain", "REPLACE_WITH_DOMAIN"),
                                       ("vpcZones", "us-east-1a")])
def test_a_new_environment_cannot_deploy_with_placeholder_settings(key, value):  # handover: other account and tenant
    import aws_cdk as cdk
    from tandem_stack import TandemStack
    app = cdk.App(context={**CONTEXT, key: value}, outdir=str(INFRA / "cdk.out" / "placeholder-test"))
    with pytest.raises(ValueError, match=key):
        TandemStack(app, "PlaceholderTest", env=cdk.Environment(account="123456789012", region="us-east-1"))


def test_zones_and_address_range_come_from_settings():  # zone names map to different zone ids per account
    import aws_cdk as cdk
    from tandem_stack import TandemStack
    app = cdk.App(context={**CONTEXT, "vpcZones": "us-east-1b,us-east-1d", "vpcCidr": "10.77.0.0/16"},
                  outdir=str(INFRA / "cdk.out" / "zones-test"))
    stack = TandemStack(app, "ZonesTest", env=cdk.Environment(account="123456789012", region="us-east-1"))
    res = Template.from_stack(stack).to_json()["Resources"]
    (vpc,) = of_type(res, "AWS::EC2::VPC").values()
    assert vpc["Properties"]["CidrBlock"] == "10.77.0.0/16"
    zones = {r["Properties"]["AvailabilityZone"] for r in of_type(res, "AWS::EC2::Subnet").values()}
    assert zones == {"us-east-1b", "us-east-1d"}
def test_sharepoint_names_are_the_tenants_own_and_required():  # never any tenant's SharePoint
    from tandem_stack import check_settings, sharepoint_domains
    assert sharepoint_domains(" Contoso ") == ("contoso.sharepoint.com", "contoso-my.sharepoint.com")
    settings = {**CONTEXT, "vpcZones": "us-east-1a,us-east-1b"}
    for missing in ("", "REPLACE_WITH_SHAREPOINT_TENANT"):
        with pytest.raises(ValueError, match="sharepointTenant"):
            check_settings(lambda key: str({**settings, "sharepointTenant": missing}.get(key, "")))
    for bad in ("", "a.b", "x/../y", "-a", "a" * 64):
        with pytest.raises(ValueError):
            sharepoint_domains(bad)
def test_dns_allowlist_uses_tenant_sharepoint_names():
    import aws_cdk as cdk
    from tandem_stack import TandemStack
    app = cdk.App(context={**CONTEXT, "sharepointTenant": "contoso"}, outdir=str(INFRA / "cdk.out" / "sp-test"))
    stack = TandemStack(app, "SpTest", suffix="sp", env=cdk.Environment(account="123456789012", region="us-east-1"))
    domains = {d for r in Template.from_stack(stack).to_json()["Resources"].values()
               if r["Type"] == "AWS::Route53Resolver::FirewallDomainList" for d in r["Properties"]["Domains"]
               if isinstance(d, str)}  # the Gateway host is a CloudFormation expression, not a string
    assert {"contoso.sharepoint.com", "contoso-my.sharepoint.com"} <= domains and "*.sharepoint.com" not in domains
def test_dns_allowlist_has_no_amazonaws_wildcard_and_names_each_service(resources):
    from tandem_stack import INTERFACE_ENDPOINTS
    (domains,) = [r['Properties']['Domains'] for r in resources.values()
                  if r['Type'] == 'AWS::Route53Resolver::FirewallDomainList' and '*' not in r['Properties']['Domains']]
    plain = [d for d in domains if isinstance(d, str)]
    assert 'amazonaws.com' not in plain and '*.amazonaws.com' not in plain
    for service in [n for n in INTERFACE_ENDPOINTS if '.' not in n] + ['dynamodb']:  # one exact name per service
        assert f'{service}.us-east-1.amazonaws.com' in plain
    # under amazonaws.com the only wildcards are the two S3 ones
    assert sorted(d for d in plain if d.startswith('*') and 'amazonaws.com' in d) == ['*.s3.amazonaws.com', '*.s3.us-east-1.amazonaws.com']
    gateway_hosts = [d for d in domains if isinstance(d, dict)]  # this Gateway's own host, built from its id
    assert len(gateway_hosts) == 1 and '.gateway.bedrock-agentcore.us-east-1.amazonaws.com' in render(gateway_hosts[0])
def test_stack_resources_are_tagged(resources):
    taggable = [r for r in resources.values() if r["Type"] == "AWS::DynamoDB::Table"]
    assert taggable and all({"Key": "project", "Value": "tandem"} in r["Properties"].get("Tags", []) for r in taggable)
def test_tables_have_point_in_time_recovery_and_api_tracing(resources):
    tables = [r["Properties"] for r in resources.values() if r["Type"] == "AWS::DynamoDB::Table"]
    assert tables and all(t["PointInTimeRecoverySpecification"]["PointInTimeRecoveryEnabled"] for t in tables)
    stages = [r["Properties"] for r in resources.values() if r["Type"] == "AWS::ApiGateway::Stage"]
    assert stages and all(s["TracingEnabled"] is True for s in stages)
def test_docker_fallback_pins_uv():
    assert "pip install -q uv==" in (INFRA / "tandem_stack.py").read_text()


def test_jira_approvals_need_no_mailbox_polling_and_the_jobs_role_holds_no_user_tokens(resources):
    schedules = [r["Properties"] for r in of_type(resources, "AWS::Scheduler::Schedule").values()]
    assert [s["ScheduleExpression"] for s in schedules] == ["rate(1 hour)"]  # the CMS alert only
    jobs = role_of(resources, "tandem-jobs")
    granted = {a for role, actions, _, _ in statements(resources) if role == jobs for a in actions}
    assert not granted & {"kms:Verify", "kms:Sign", "bedrock-agentcore:GetWorkloadAccessTokenForUserId",
                          "bedrock-agentcore:GetResourceOauth2Token", "bedrock-agentcore:InvokeAgentRuntime"}
    fn = next(v for v in of_type(resources, "AWS::Lambda::Function").values()
              if v["Properties"]["FunctionName"] == "tandem-jobs")
    assert "TANDEM_SIGNING_KEY_ID" not in fn["Properties"]["Environment"]["Variables"]
    relay = role_of(resources, "tandem-relay")
    relay_granted = {a for role, actions, _, _ in statements(resources) if role == relay for a in actions}
    assert {"kms:Sign", "kms:Verify"} <= relay_granted  # it re-checks stored watches before showing one


def test_the_approvals_target_takes_a_signed_decision_not_a_bare_outcome(resources):
    (target,) = [t["Properties"] for t in of_type(resources, "AWS::BedrockAgentCore::GatewayTarget").values()
                 if t["Properties"]["Name"] == "Approvals"]
    (tool,) = target["TargetConfiguration"]["Mcp"]["Lambda"]["ToolSchema"]["InlinePayload"]
    assert set(tool["InputSchema"]["Properties"]) == {"approval", "watch", "signature", "decision", "decision_signature"}
    (runtime,) = of_type(resources, "AWS::BedrockAgentCore::Runtime").values()
    assert render(runtime["Properties"]["EnvironmentVariables"]["TANDEM_WEB_URL"]).endswith("/prod/web")


def test_web_search_can_be_turned_off_completely():
    import aws_cdk as cdk
    from tandem_stack import TandemStack
    app = cdk.App(context={**CONTEXT, "webSearch": "off"}, outdir=str(INFRA / "cdk.out" / "web-off-test"))
    stack = TandemStack(app, "WebOffTest", suffix="wo", env=cdk.Environment(account="123456789012", region="us-east-1"))
    template = Template.from_stack(stack).to_json()
    names = [r["Properties"]["Name"] for r in template["Resources"].values()
             if r["Type"] == "AWS::BedrockAgentCore::GatewayTarget"]
    assert "Web" not in names and "Approvals" in names
    (runtime,) = [r for r in template["Resources"].values() if r["Type"] == "AWS::BedrockAgentCore::Runtime"]
    assert runtime["Properties"]["EnvironmentVariables"]["TANDEM_WEB_SEARCH"] == "off"
    assert template["Outputs"]["WebSearch"]["Value"] == "off"  # setup_agentcore.py then skips the web-search rules
    with pytest.raises(ValueError):
        TandemStack(cdk.App(context={**CONTEXT, "webSearch": "maybe"}), "Bad", suffix="bd",
                    env=cdk.Environment(account="123456789012", region="us-east-1"))


def test_every_log_group_uses_the_data_key_and_the_configured_retention(resources):
    groups = of_type(resources, "AWS::Logs::LogGroup")
    assert groups and all("KmsKeyId" in g["Properties"] and g["Properties"]["RetentionInDays"] == 30
                          for g in groups.values()), {k: g["Properties"].keys() for k, g in groups.items()}


def test_cdk_nag_aws_solutions_checks_pass_with_a_written_reason_for_each_suppression(monkeypatch):  # review P-1
    pytest.importorskip("cdk_nag")
    monkeypatch.syspath_prepend(str(INFRA))
    import aws_cdk as cdk
    from aws_cdk.assertions import Annotations, Match
    from nag import SUPPRESSIONS, check
    from tandem_stack import TandemStack
    stack = TandemStack(cdk.App(context=CONTEXT, outdir=str(INFRA / "cdk.out" / "nag-test")), "NagTest", suffix="ng",
                        env=cdk.Environment(account="123456789012", region="us-east-1"))
    check(stack)
    found = Annotations.from_stack(stack)
    rule = Match.string_like_regexp("AwsSolutions-.*")
    problems = [str(m.entry.data)[:200] for m in (*found.find_error("*", rule), *found.find_warning("*", rule))]
    assert problems == []
    assert all(len(s.reason) > 60 for s in SUPPRESSIONS)


def test_only_actions_without_a_resource_type_use_a_wildcard_resource(resources):  # keeps the IAM5 reason true
    unscoped = {"bedrock:InvokeGuardrailChecks", "xray:PutTraceSegments", "xray:PutTelemetryRecords",
                "cloudwatch:PutMetricData"}
    for role, actions, targets, condition in statements(resources):
        if "*" in targets:
            assert set(actions) <= unscoped, (role, actions)
            if "cloudwatch:PutMetricData" in actions:
                assert condition == {"StringEquals": {"cloudwatch:namespace": "bedrock-agentcore"}}


def test_vpc_flow_logs_record_every_connection(resources):  # covers literal-IP traffic that DNS filtering can't see
    (flow,) = of_type(resources, "AWS::EC2::FlowLog").values()
    assert flow["Properties"]["TrafficType"] == "ALL" and flow["Properties"]["LogDestinationType"] == "cloud-watch-logs"
