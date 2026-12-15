# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""The Tandem stack (us-east-1).

Exposure: the only public surface is one regional REST API with AWS WAF and two routes,
POST /api/messages and GET /oauth/callback, both gated by the relay (Bot Framework JWT; Entra
OIDC check before any token binding). Runtime and Gateway accept only the user's Entra JWT for
the Tandem API audience (or SigV4 when identityMode is sigv4). No bucket, no public datastore, no
inbound ports. Every store uses the customer managed data key; approvals are signed with an
asymmetric KMS key whose kms:Sign is granted to the relay role only.

Not in this template (scripts/, run after `cdk deploy`): the Microsoft and Atlassian OAuth
credential providers (they hold client secrets; scripts/setup_identity.py), the Graph and Jira
OpenAPI Gateway targets (they need those provider ARNs) and the Cedar policies (they name the
targets' tools); scripts/setup_agentcore.py creates them idempotently and its docstring says why
they are not CfnOAuth2CredentialProvider, CfnGatewayTarget and CfnPolicy resources. Until then the
policy engine has no permit, so every Gateway call is denied (fail closed).

Context: identityMode user-jwt (default) or sigv4 (fallback); policyMode ENFORCE (default)
or LOG_ONLY; modelId must be a us. inference profile.
"""
from __future__ import annotations

import re
import shutil
# Bundling runs uv with fixed argument lists: no shell and no user input (see _uv_export and the nosec marks).
import subprocess  # nosec B404
from pathlib import Path

import jsii
from aws_cdk import (
    BundlingOptions,
    CfnOutput,
    DockerImage,
    Duration,
    ILocalBundling,
    RemovalPolicy,
    Stack,
)
from aws_cdk import aws_apigateway as apigw
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_cloudwatch_actions as cw_actions
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_s3_assets as s3_assets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_lambda_destinations as destinations
from aws_cdk import aws_logs as logs
from aws_cdk import aws_route53resolver as resolver
from aws_cdk import aws_scheduler as scheduler
from aws_cdk import aws_secretsmanager as secretsmanager
from aws_cdk import aws_sns as sns
from aws_cdk import aws_sns_subscriptions as subscriptions
from aws_cdk import aws_sqs as sqs
from aws_cdk import aws_wafv2 as wafv2
from constructs import Construct

ROOT = Path(__file__).resolve().parent.parent
ASSET_EXCLUDE = [".venv", ".git", "cdk.out", "infra", "tests", "docs", "teams", "scripts",
                 "gateway", "policy", "**/__pycache__", "*.md", ".gitignore", ".pytest_cache", ".DS_Store"]
RUNTIME_NAME = "tandem_agent"
RELAY_NAME, APPROVALS_NAME, JOBS_NAME = "tandem-relay", "tandem-approvals", "tandem-jobs"
# What the jobs Lambda (hourly CMS alert) reads: state, Bot Connector, tenant. No signing key, runtime or vault names.
JOBS_ENV = ("TANDEM_TABLE_NAME", "TANDEM_TENANT_ID", "TANDEM_BOT_APP_ID", "TANDEM_ALLOWED_SERVICE_HOSTS",
            "TANDEM_BOT_SECRET_ARN", "TANDEM_SUPPORT_URL", "TANDEM_METRICS")
RELAY_WORKLOAD = "tandem-relay"
INFERENCE_REGIONS = ("us-east-1", "us-east-2", "us-west-2")
IDENTITY_MODES, POLICY_MODES = ("user-jwt", "sigv4"), ("ENFORCE", "LOG_ONLY")
# AgentCore Runtime VPC mode supports only some zone IDs (use1-az1, az2, az4; az6 on platform version V2 only).
# Zone names map to IDs per account:
# each account sets context vpcZones after checking
# `aws ec2 describe-availability-zones --region us-east-1 --query 'AvailabilityZones[].[ZoneName,ZoneId]'`.
DEFAULT_VPC_ZONES, DEFAULT_VPC_CIDR = "us-east-1a,us-east-1b", "10.40.0.0/16"
SHAREPOINT_TENANT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def check_settings(get) -> None:
    """Fail the synth with the setting's name, so a new environment can't deploy with missing or placeholder values."""
    problems = [f"{key} must be {what} (infra/cdk.json)" for key, ok, what in (
        ("tenantId", GUID.match(get("tenantId")), "the Entra tenant id (a GUID)"),
        ("vpcBotAppId", GUID.match(get("vpcBotAppId")), "the Tandem Bot app id (a GUID)"),
        ("tandemApiAudience", get("tandemApiAudience").startswith("api://")
         and GUID.match(get("tandemApiAudience").removeprefix("api://")), "api://<Tandem API app id>"),
        ("approverDomain", "." in get("approverDomain") and "REPLACE" not in get("approverDomain"),
         "the company mail domain"),
        ("vpcZones", len([z for z in get("vpcZones").split(",") if z.strip()]) == 2, "two zone names, comma-separated"),
        ("sharepointTenant", SHAREPOINT_TENANT.fullmatch(get("sharepointTenant").strip().lower()),
         "the first part of your <tenant>.sharepoint.com address"),
    ) if not ok]
    if problems:
        raise ValueError("Tandem settings: " + "; ".join(problems))
# AWS traffic over PrivateLink; the only internet exit is one NAT, with a DNS allowlist.
INTERFACE_ENDPOINTS = ("bedrock-agentcore", "bedrock-agentcore.gateway", "bedrock-runtime", "kms", "secretsmanager",
                       "logs", "lambda", "sts", "xray")
# What workloads in the VPC may resolve. Gateway -> Graph and Identity -> Entra run outside the VPC (AWS-managed).
# AWS service names are added by aws_domains() and the Gateway host in __init__: nothing else under amazonaws.com resolves.
ALLOWED_DOMAINS = ("login.botframework.com", "login.microsoftonline.com",
                   "smba.trafficmanager.net", "*.smba.trafficmanager.net", "graph.microsoft.com",
                   "time.aws.com",  # time.aws.com: clock sync inside the AgentCore Runtime
                   "api.coverage.cms.gov")  # public CMS Coverage API reports (relay and jobs)
# SharePoint hosts: your tenant's two names only (context sharepointTenant, required), never any tenant's. The agent
# uploads file bytes straight to the OneDrive upload URL (<tenant>-my.sharepoint.com), so the allowlist needs them.
def sharepoint_domains(tenant: str) -> tuple[str, ...]:
    tenant = tenant.strip().lower()
    if not SHAREPOINT_TENANT.fullmatch(tenant):
        raise ValueError("sharepointTenant must be the first part of <tenant>.sharepoint.com (letters, digits, hyphens)")
    return (f"{tenant}.sharepoint.com", f"{tenant}-my.sharepoint.com")
def aws_domains(region: str) -> tuple[str, ...]:
    """The AWS names the workloads resolve: the services behind the VPC endpoints, DynamoDB, and S3. The two S3 buckets
    AgentCore uses have names that differ per account and deployment, so S3 keeps its two wildcards. The Gateway host
    is added in the stack, because it contains the Gateway id."""
    services = [n for n in INTERFACE_ENDPOINTS if "." not in n] + ["dynamodb"]
    return (*(f"{s}.{region}.amazonaws.com" for s in services), "s3.amazonaws.com", f"s3.{region}.amazonaws.com",
            "*.s3.amazonaws.com", f"*.s3.{region}.amazonaws.com")
CONTENT_FREE_SPANS = {"OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT": "false"}  # traces carry no message content
# Lambda dependencies come from uv.lock, pinned with hashes.
# --color never: the CDK CLI sets FORCE_COLOR, which makes uv put ANSI codes into the exported file.
EXPORT = ["uv", "export", "--frozen", "--no-dev", "--no-emit-project", "--color", "never", "--format", "requirements-txt"]
def _uv_export() -> str:
    """requirements.txt text from uv.lock (hash-pinned). Fixed argument list: no shell, no user input."""
    return subprocess.run(["uv", *EXPORT[1:]], cwd=ROOT, check=True, capture_output=True, text=True).stdout  # nosec B603 B607


@jsii.implements(ILocalBundling)
class UvBundling:
    """Bundle the Lambda code with uv on the build machine (no Docker needed for the Lambdas)."""

    def try_bundle(self, output_dir: str, *, image=None, **_) -> bool:
        if shutil.which("uv") is None:
            return False
        out = Path(output_dir)
        (out / "requirements.txt").write_text(_uv_export())
        subprocess.run(["uv", "pip", "install", "--quiet", "--require-hashes", "--target", output_dir,  # nosec B603 B607
                        "--python-version", "3.13", "--python-platform", "aarch64-manylinux_2_28",
                        "--only-binary", ":all:", "-r", str(out / "requirements.txt")], check=True)
        (out / "requirements.txt").unlink()
        for source, target in ((ROOT / "bot", "bot"), (ROOT / "lambdas", "lambdas"), (ROOT / "src" / "tandem", "tandem")):
            shutil.copytree(source, out / target, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
        return True


@jsii.implements(ILocalBundling)
class AgentCodeBundling:
    """AgentCore Runtime direct code deployment: an arm64 Linux zip built with uv on this machine (no Docker).

    The output folder becomes the zip CDK uploads; main.py at its root is the Runtime entry point.
    """

    def try_bundle(self, output_dir: str, *, image=None, **_) -> bool:
        if shutil.which("uv") is None:
            return False
        out = Path(output_dir)
        (out / "requirements.txt").write_text(_uv_export())
        subprocess.run(["uv", "pip", "install", "--quiet", "--require-hashes", "--target", output_dir,  # nosec B603 B607
                        "--python-version", "3.13", "--python-platform", "aarch64-manylinux2014",
                        "--only-binary", ":all:", "-r", str(out / "requirements.txt")], check=True)
        (out / "requirements.txt").unlink()
        shutil.copytree(ROOT / "src" / "tandem", out / "tandem", dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("__pycache__"))
        (out / "main.py").write_text("from tandem.agent import _create_app\n\n_create_app().run()\n")
        for path in [out, *out.rglob("*")]:  # Runtime needs 755 on folders and 644 on files
            path.chmod(0o755 if path.is_dir() else 0o644)
        return True


class TandemStack(Stack):
    """Tandem in a VPC with Teams, the web chat and web search.
    `suffix` goes on every fixed name (-<suffix> / _<suffix>), to run a second copy in the same account.
    `overrides` replaces context values for this stack only."""

    def __init__(self, scope: Construct, construct_id: str, *, suffix: str = "",
                 overrides: dict | None = None, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.suffix = suffix
        values = {**{k: v for k, v in (overrides or {}).items() if v}}
        ctx = lambda key, default="": str(values.get(key) or self.node.try_get_context(key) or default)  # noqa: E731
        dash, under = self.dash, self.under
        check_settings(lambda key: ctx(key, {"vpcZones": DEFAULT_VPC_ZONES}.get(key, "")))
        self.vpc_zones = [z.strip() for z in ctx("vpcZones", DEFAULT_VPC_ZONES).split(",")]
        self.vpc_cidr = ctx("vpcCidr", DEFAULT_VPC_CIDR)
        retention = {30: logs.RetentionDays.ONE_MONTH, 90: logs.RetentionDays.THREE_MONTHS,
                     180: logs.RetentionDays.SIX_MONTHS, 365: logs.RetentionDays.ONE_YEAR}
        self.log_days = int(ctx("logRetentionDays", "30"))
        if self.log_days not in retention:
            raise ValueError(f"logRetentionDays must be one of {sorted(retention)}")
        self.log_retention = retention[self.log_days]  # audit retention
        self.model_id, tenant = ctx("modelId"), ctx("tenantId")
        identity_mode, policy_mode = ctx("identityMode", "user-jwt"), ctx("policyMode", "ENFORCE")
        audience = ctx("tandemApiAudience")
        self.providers = {"microsoft": ctx("tandemApiProvider", "tandem-microsoft"),
                          "atlassian": ctx("atlassianProvider", "tandem-atlassian")}
        if not self.model_id.startswith("us."):
            raise ValueError("modelId must be a us. inference profile")
        if identity_mode not in IDENTITY_MODES or policy_mode not in POLICY_MODES:
            raise ValueError(f"identityMode must be one of {IDENTITY_MODES} and policyMode one of {POLICY_MODES}")
        user_jwt = identity_mode == "user-jwt"
        discovery = f"https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration"
        # Entra v2 access tokens (accessTokenAcceptedVersion 2) carry the API's client id GUID as aud, not the
        # api:// URI; v1 tokens carry the URI. Accept both, nothing else.
        audiences = list(dict.fromkeys([audience, audience.removeprefix("api://")]))
        # azp: only tokens issued to the Tandem API app itself (the vault's client, also the web chat's), so a token
        # another app in the tenant obtains for this audience is refused. allowed_clients checks client_id, which Entra
        # v2 access tokens don't carry, hence a custom claim.
        self.client_claims = [audience.removeprefix("api://")]

        # ---- keys and state ----
        data_key = kms.Key(self, "DataKey", alias=f"alias/{dash('tandem-data')}", enable_key_rotation=True,
                           removal_policy=RemovalPolicy.RETAIN, description="Tandem data at rest")
        data_key.add_to_resource_policy(iam.PolicyStatement(
            principals=[iam.ServicePrincipal(f"logs.{self.region}.amazonaws.com")],
            actions=["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"],
            resources=["*"],  # in a key policy "*" means this key
            conditions={"ArnLike": {"kms:EncryptionContext:aws:logs:arn":
                                    f"arn:aws:logs:{self.region}:{self.account}:log-group:*"}}))
        signing_key = kms.Key(self, "SigningKey", alias=f"alias/{dash('tandem-approvals')}", key_spec=kms.KeySpec.RSA_2048,
                              key_usage=kms.KeyUsage.SIGN_VERIFY, removal_policy=RemovalPolicy.RETAIN,
                              description="Relay-signed approvals and watches")
        self.data_key, self.signing_key = data_key, signing_key
        self.vpc, self.workload_sg = self._network()
        table = dynamodb.Table(
            self, "State", table_name=dash("tandem-state"),
            partition_key=dynamodb.Attribute(name="pk", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="sk", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST, time_to_live_attribute="ttl",
            point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                point_in_time_recovery_enabled=True),
            encryption=dynamodb.TableEncryption.CUSTOMER_MANAGED, encryption_key=data_key,
            removal_policy=RemovalPolicy.RETAIN)
        table.add_global_secondary_index(  # sparse: only active watches carry watch_index
            index_name="active-watches", partition_key=dynamodb.Attribute(name="watch_index",
                                                                           type=dynamodb.AttributeType.STRING))
        self.table = table
        # The operator sets the value after deploy; no secret value is in code.
        bot_secret = secretsmanager.Secret(self, "BotClientSecret", secret_name=f"tandem/{dash('bot-client-secret')}",
                                           encryption_key=data_key,
                                           description="Entra ID client secret of the Tandem Bot app (set by the operator)")
        memory = agentcore.CfnMemory(
            self, "Memory", name=under("tandem_memory"), event_expiry_duration=30, encryption_key_arn=data_key.key_arn,
            description="Tandem per-user preferences (preference strategy only, security section 7)",
            memory_strategies=[agentcore.CfnMemory.MemoryStrategyProperty(
                user_preference_memory_strategy=agentcore.CfnMemory.UserPreferenceMemoryStrategyProperty(
                    name="preferences", namespaces=["/preferences/{actorId}/"]))])

        # ---- AgentCore tools ----
        code = agentcore.CfnCodeInterpreterCustom(
            self, "CodeInterpreter", name=under("tandem_code"), description="Office files for Tandem",
            network_configuration=agentcore.CfnCodeInterpreterCustom.CodeInterpreterNetworkConfigurationProperty(
                network_mode="SANDBOX"))
        # Website tasks use this browser. Changing its description replaces the browser.
        browser = agentcore.CfnBrowserCustom(
            self, "Browser", name=under("tandem_browser"), description="Tandem website tasks",
            network_configuration=agentcore.CfnBrowserCustom.BrowserNetworkConfigurationProperty(network_mode="PUBLIC"))
        engine = agentcore.CfnPolicyEngine(self, "PolicyEngine", name=under("tandem_policy"),
                                           encryption_key_arn=data_key.key_arn,
                                           description="Approval rules for Tandem writes (policy/*.cedar)")

        # ---- public REST API (created first so the relay can know its callback URL) ----
        api_logs = logs.LogGroup(self, "ApiAccessLogs", retention=self.log_retention,
                                 encryption_key=data_key, removal_policy=RemovalPolicy.DESTROY)
        api = apigw.RestApi(
            self, "Api", rest_api_name=dash("tandem-bot"), endpoint_types=[apigw.EndpointType.REGIONAL],
            cloud_watch_role=False, disable_execute_api_endpoint=False,
            deploy_options=apigw.StageOptions(
                stage_name="prod", throttling_rate_limit=20, throttling_burst_limit=50, tracing_enabled=True,
                access_log_destination=apigw.LogGroupLogDestination(api_logs),
                access_log_format=apigw.AccessLogFormat.custom(
                    '{"requestId":"$context.requestId","ip":"$context.identity.sourceIp",'
                    '"route":"$context.resourcePath","status":"$context.status",'
                    '"waf":"$context.wafResponseCode","latency":"$context.responseLatency"}')))
        callback_url = f"https://{api.rest_api_id}.execute-api.{self.region}.amazonaws.com/prod/oauth/callback"
        web_url = f"https://{api.rest_api_id}.execute-api.{self.region}.amazonaws.com/prod/web"  # the approval link opens it
        self.relay_workload = dash(RELAY_WORKLOAD)
        self.vault_workload = self.relay_workload
        workload = agentcore.CfnWorkloadIdentity(self, "RelayWorkload", name=self.relay_workload,
                                                 allowed_resource_oauth2_return_urls=[callback_url])

        # ---- Lambdas ----
        lambda_code = lambda_.Code.from_asset(str(ROOT), exclude=ASSET_EXCLUDE + ["Dockerfile"], bundling=BundlingOptions(
            image=DockerImage.from_registry("public.ecr.aws/sam/build-python3.13"), local=UvBundling(),
            command=["bash", "-c", "pip install -q uv==0.12.0 && " + " ".join(EXPORT) + " -o /tmp/requirements.txt && " +
                     "pip install -q --require-hashes -r /tmp/requirements.txt -t /asset-output && " +
                     "cp -r bot lambdas /asset-output/ && cp -r src/tandem /asset-output/"]))
        env = {"TANDEM_TABLE_NAME": table.table_name, "TANDEM_SIGNING_KEY_ID": signing_key.key_arn,
               "TANDEM_TENANT_ID": tenant, "TANDEM_IDENTITY_MODE": identity_mode, "TANDEM_MODEL_ID": self.model_id,
               "TANDEM_API_AUDIENCE": audience, "TANDEM_API_PROVIDER": self.providers["microsoft"],
               "TANDEM_RELAY_WORKLOAD": self.vault_workload, "TANDEM_CALLBACK_URL": callback_url,
               "TANDEM_SIGNIN_RETURN_URL": callback_url,
               "TANDEM_JIRA_APPROVED_STATUS": ctx("jiraApprovedStatus", "Approved"),
               "TANDEM_JIRA_REJECTED_STATUS": ctx("jiraRejectedStatus", "Rejected"),
               "TANDEM_SUPPORT_URL": ctx("supportUrl"), "TANDEM_METRICS": "on"}
        approvals = self._function("Approvals", dash(APPROVALS_NAME), "lambdas.approvals.handler.handler", lambda_code,
                                   env, Duration.seconds(10), data_key)

        # ---- Gateway with Policy and the Approvals target ----
        self.gateway_name = dash("tandem-gateway")
        gateway_role = iam.Role(self, "GatewayRole", assumed_by=iam.ServicePrincipal(
            "bedrock-agentcore.amazonaws.com", conditions={"StringEquals": {"aws:SourceAccount": self.account}}))
        jwt_auth = agentcore.CfnGateway.AuthorizerConfigurationProperty(
            custom_jwt_authorizer=agentcore.CfnGateway.CustomJWTAuthorizerConfigurationProperty(
                discovery_url=discovery, allowed_audience=audiences, custom_claims=[self._azp(agentcore.CfnGateway)]))
        gateway = agentcore.CfnGateway(
            self, "Gateway", name=self.gateway_name, protocol_type="MCP", role_arn=gateway_role.role_arn,
            authorizer_type="CUSTOM_JWT" if user_jwt else "AWS_IAM",
            authorizer_configuration=jwt_auth if user_jwt else None, kms_key_arn=data_key.key_arn,
            description="Tandem tools: Graph and Jira OpenAPI targets, Approvals target",
            policy_engine_configuration=agentcore.CfnGateway.GatewayPolicyEngineConfigurationProperty(
                arn=engine.attr_policy_engine_arn, mode=policy_mode))
        self._grant_gateway(gateway_role, approvals, data_key, engine.attr_policy_engine_arn)
        gateway.node.add_dependency(gateway_role)
        self.dns_allowed.domains = [*self.dns_names,
                                    f"{gateway.attr_gateway_identifier}.gateway.bedrock-agentcore.{self.region}.amazonaws.com"]
        tool_schema = agentcore.CfnGatewayTarget.SchemaDefinitionProperty
        string = tool_schema(type="string")
        target = agentcore.CfnGatewayTarget(
            self, "ApprovalsTarget", name="Approvals", gateway_identifier=gateway.attr_gateway_identifier,
            description="Records a relay-signed approval so Policy can match it",
            credential_provider_configurations=[agentcore.CfnGatewayTarget.CredentialProviderConfigurationProperty(
                credential_provider_type="GATEWAY_IAM_ROLE")],
            target_configuration=agentcore.CfnGatewayTarget.TargetConfigurationProperty(
                mcp=agentcore.CfnGatewayTarget.McpTargetConfigurationProperty(
                    lambda_=agentcore.CfnGatewayTarget.McpLambdaTargetConfigurationProperty(
                        lambda_arn=approvals.function_arn,
                        tool_schema=agentcore.CfnGatewayTarget.ToolSchemaProperty(inline_payload=[
                            agentcore.CfnGatewayTarget.ToolDefinitionProperty(
                                name="record_approval",
                                description="Record a relay-signed approval, or a relay-signed watch with the " +
                                            "approver's relay-signed decision. Called only by Tandem's decide path.",
                                input_schema=tool_schema(type="object", required=["signature"], properties={
                                    "approval": string, "watch": string, "signature": string, "decision": string,
                                    "decision_signature": string}),
                                # Temporal rules match output.* fields, which Policy only knows when they are declared here.
                                output_schema=tool_schema(type="object", required=["approved"], properties={
                                    "approved": tool_schema(type="boolean"), "decision": string, "tool": string,
                                    "itemId": string, "comment": string, "transitionId": string, "reason": string}))])))))
        target.node.add_dependency(gateway_role)
        # AgentCore Web Search connector (context webSearch, default on). Queries are served inside AWS from an
        # Amazon-operated index and aren't sent to a third-party search engine (AWS docs); Policy permits and screens them.
        web_search = str(self.node.try_get_context("webSearch") or "on")
        if web_search not in ("on", "off"):
            raise ValueError("webSearch must be on or off")
        if web_search == "on":
            self._web_search_target(gateway, gateway_role)

        # ---- agent runtime ----
        # Direct code deployment (zip in the CDK assets bucket), so no Docker is needed to deploy.
        agent_code = s3_assets.Asset(self, "AgentCode", path=str(ROOT), exclude=ASSET_EXCLUDE + [
            "bot", "lambdas", "Dockerfile"], bundling=BundlingOptions(
                image=DockerImage.from_registry("public.ecr.aws/sam/build-python3.13"), local=AgentCodeBundling(),
                command=["bash", "-c", "echo uv is required to bundle the agent code && exit 1"]))
        self.runtime_name = under(RUNTIME_NAME)
        agent_role = iam.Role(self, "AgentRole", assumed_by=iam.ServicePrincipal(
            "bedrock-agentcore.amazonaws.com", conditions={"StringEquals": {"aws:SourceAccount": self.account}}))
        agent_code.grant_read(agent_role)
        self._grant_agent(agent_role, memory, code, gateway, None if user_jwt else gateway.attr_gateway_arn, browser)
        runtime = agentcore.CfnRuntime(
            self, "Runtime", agent_runtime_name=self.runtime_name, role_arn=agent_role.role_arn,
            description="Tandem Strands agent",
            agent_runtime_artifact=agentcore.CfnRuntime.AgentRuntimeArtifactProperty(
                code_configuration=agentcore.CfnRuntime.CodeConfigurationProperty(
                    code=agentcore.CfnRuntime.CodeProperty(s3=agentcore.CfnRuntime.S3LocationProperty(
                        bucket=agent_code.s3_bucket_name, prefix=agent_code.s3_object_key)),
                    entry_point=["main.py"], runtime="PYTHON_3_13")),
            authorizer_configuration=agentcore.CfnRuntime.AuthorizerConfigurationProperty(
                custom_jwt_authorizer=agentcore.CfnRuntime.CustomJWTAuthorizerConfigurationProperty(
                    discovery_url=discovery, allowed_audience=audiences,
                    custom_claims=[self._azp(agentcore.CfnRuntime)])) if user_jwt else None,
            request_header_configuration=agentcore.CfnRuntime.RequestHeaderConfigurationProperty(
                request_header_allowlist=["Authorization"]) if user_jwt else None,
            # VPC mode: outbound through the VPC; inbound is the JWT authorizer, no listener is exposed.
            network_configuration=self._runtime_network(),
            protocol_configuration="HTTP",
            # runtimeIdleSeconds: end a user's idle session sooner (cost: memory is billed while a session is warm).
            # Tandem reloads the conversation from Memory on every request, so a new session loses nothing.
            lifecycle_configuration=agentcore.CfnRuntime.LifecycleConfigurationProperty(
                idle_runtime_session_timeout=int(ctx("runtimeIdleSeconds")),
                max_lifetime=int(ctx("runtimeMaxLifetimeSeconds", "28800"))) if ctx("runtimeIdleSeconds") else None,
            environment_variables={
                **{k: v for k, v in env.items() if k not in ("TANDEM_CALLBACK_URL", "TANDEM_RELAY_WORKLOAD",
                                                             "TANDEM_API_PROVIDER")},
                "TANDEM_MEMORY_ID": memory.attr_memory_id, "TANDEM_GATEWAY_URL": gateway.attr_gateway_url,
                "TANDEM_CODE_INTERPRETER_ID": code.attr_code_interpreter_id, "TANDEM_BROWSER_ID": browser.attr_browser_id,
                "TANDEM_JIRA_CLOUD_ID": ctx("jiraCloudId"), "TANDEM_JIRA_SITE_URL": ctx("jiraSiteUrl"),
                "TANDEM_APPROVER_DOMAIN": ctx("approverDomain"), "TANDEM_WEB_URL": web_url, **CONTENT_FREE_SPANS,
                "TANDEM_WEB_SEARCH": web_search,
                # The AgentCore SDK binds 0.0.0.0 only when it detects a container; the Runtime's health check
                # and invocations need it (AWS's generated Dockerfile sets the same flag).
                "DOCKER_CONTAINER": "1"})
        runtime.node.add_dependency(agent_role)
        # AgentCore creates /aws/bedrock-agentcore/runtimes/<id>-DEFAULT itself, so the stack must not declare it
        # (AlreadyExists). scripts/setup_agentcore.py sets its 30-day retention.

        # ---- relay and jobs ----
        caller_env = {**env, "TANDEM_BOT_APP_ID": ctx("botAppId"), "TANDEM_ALLOWED_SERVICE_HOSTS": ctx("allowedServiceHosts"),
                      "TANDEM_MEMORY_ID": memory.attr_memory_id,  # the relay reads the web chat's history
                      # New agent code -> new Runtime session ids, so no warm microVM keeps running old code.
                      "TANDEM_AGENT_CODE_VERSION": agent_code.asset_hash[:12],
                      "TANDEM_AGENT_RUNTIME_ARN": runtime.attr_agent_runtime_arn, "TANDEM_BOT_SECRET_ARN": bot_secret.secret_arn}
        relay_name = dash(RELAY_NAME)
        # 210 s: a near-expiry token wait (up to 125 s, tandem.tokens) plus one agent call (60 s) must fit.
        relay = self._function("Relay", relay_name, "bot.relay.handler", lambda_code, caller_env, Duration.seconds(210),
                               data_key)
        # The hourly CMS alert only: public data, no user token, no signing key, no agent call.
        jobs = self._function("Jobs", dash(JOBS_NAME), "lambdas.jobs.handler.handler", lambda_code,
                              {k: v for k, v in caller_env.items() if k in JOBS_ENV}, Duration.minutes(4), data_key)
        # The async half posts its own failure card, also just before its timeout (bot/relay.py run_job). A crash
        # or out-of-memory can't, so failed runs land in this queue and raise an alarm. No retry: a retry could send
        # a reply twice.
        failed_jobs = sqs.Queue(self, "RelayFailedJobs", queue_name=dash("tandem-relay-failed"),
                                encryption=sqs.QueueEncryption.KMS, encryption_master_key=data_key,
                                retention_period=Duration.days(14), enforce_ssl=True)
        relay.configure_async_invoke(retry_attempts=0, on_failure=destinations.SqsDestination(failed_jobs))
        alarms = sns.Topic(self, "Alarms", topic_name=dash("tandem-alarms"), master_key=data_key)
        if ctx("alarmEmail"):  # AWS sends a confirmation link; nothing is delivered until it is clicked
            alarms.add_subscription(subscriptions.EmailSubscription(ctx("alarmEmail")))
        data_key.add_to_resource_policy(iam.PolicyStatement(  # CloudWatch alarms publish to the encrypted topic
            principals=[iam.ServicePrincipal("cloudwatch.amazonaws.com")],
            actions=["kms:Decrypt", "kms:GenerateDataKey*"], resources=["*"],
            conditions={"StringEquals": {"aws:SourceAccount": self.account}}))
        failed_alarm = cloudwatch.Alarm(
            self, "RelayFailedJobsAlarm", alarm_name=dash("tandem-relay-failed-jobs"),
            alarm_description="A Tandem request crashed or ran out of memory; the user may have had no reply. "
                              "Messages in the queue hold the job (user id, trace id).",
            metric=failed_jobs.metric_approximate_number_of_messages_visible(period=Duration.minutes(5),
                                                                              statistic="Maximum"),
            threshold=1, evaluation_periods=1,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING)
        failed_alarm.add_alarm_action(cw_actions.SnsAction(alarms))
        relay.add_to_role_policy(iam.PolicyStatement(
            actions=["lambda:InvokeFunction"],
            resources=[f"arn:aws:lambda:{self.region}:{self.account}:function:{relay_name}"]))
        relay.add_to_role_policy(iam.PolicyStatement(actions=["kms:Sign"], resources=[signing_key.key_arn]))
        # admin settings live in their own table; the relay can only read it (scripts/admin.py writes it).
        admin_table = dynamodb.Table(
            self, "AdminSettings", table_name=dash("tandem-admin"),
            partition_key=dynamodb.Attribute(name="pk", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST, encryption=dynamodb.TableEncryption.CUSTOMER_MANAGED,
            encryption_key=data_key, removal_policy=RemovalPolicy.RETAIN,
            point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                point_in_time_recovery_enabled=True))
        relay.add_to_role_policy(iam.PolicyStatement(actions=["dynamodb:GetItem"], resources=[admin_table.table_arn]))
        relay.add_environment("TANDEM_ADMIN_TABLE", admin_table.table_name)
        CfnOutput(self, "AdminTableName", value=admin_table.table_name)
        self._dashboard()
        # The key policy enforces it too: without this, any principal with kms:* in the account could sign approvals.
        signing_key.add_to_resource_policy(iam.PolicyStatement(
            effect=iam.Effect.DENY, principals=[iam.AnyPrincipal()], actions=["kms:Sign"], resources=["*"],
            conditions={"ArnNotEquals": {"aws:PrincipalArn": relay.role.role_arn}}))
        # The web chat's history after a refresh: read only, and only this Memory (keyed by the verified oid in code).
        relay.add_to_role_policy(iam.PolicyStatement(actions=["bedrock-agentcore:ListEvents"],
                                                     resources=[memory.attr_memory_arn]))
        relay.add_to_role_policy(iam.PolicyStatement(actions=["kms:DescribeKey"], resources=[data_key.key_arn]))
        # Query on the table only (the user's own pk in code): cancel, Earlier chats, Document alerts. No index access.
        relay.add_to_role_policy(iam.PolicyStatement(
            actions=["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
                     "dynamodb:Query"],
            resources=[table.table_arn]))
        # PutItem: alert notices for the web chat inbox.
        jobs.add_to_role_policy(iam.PolicyStatement(
            actions=["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query"],
            resources=[table.table_arn, f"{table.table_arn}/index/active-watches"]))
        approvals.add_to_role_policy(iam.PolicyStatement(actions=["dynamodb:PutItem", "dynamodb:UpdateItem"],
                                                         resources=[table.table_arn]))
        for fn in (approvals, jobs, relay):
            data_key.grant_encrypt_decrypt(fn)
        # Verify: the Approvals target, and the relay for stored watches on the approval page (the agent writes them).
        for fn in (approvals, relay):
            fn.add_to_role_policy(iam.PolicyStatement(actions=["kms:Verify"], resources=[signing_key.key_arn]))
        bot_secret.grant_read(jobs)  # Bot Connector notices
        bot_secret.grant_read(relay)
        self._grant_token_fetch(relay, workload)
        if not user_jwt:
            relay.add_to_role_policy(iam.PolicyStatement(
                actions=["bedrock-agentcore:InvokeAgentRuntime", "bedrock-agentcore:InvokeAgentRuntimeForUser"],
                resources=[runtime.attr_agent_runtime_arn, f"{runtime.attr_agent_runtime_arn}/runtime-endpoint/DEFAULT"]))

        # ---- the two public routes, behind WAF ----
        integration = apigw.LambdaIntegration(relay)
        api.root.add_resource("api").add_resource("messages").add_method("POST", integration)
        api.root.add_resource("oauth").add_resource("callback").add_method("GET", integration)
        # Web chat: page and static files public; /web/chat and /web/result need an Entra token
        page = api.root.add_resource("web")
        page.add_method("GET", integration)
        page.add_resource("static").add_resource("{file}").add_method("GET", integration)
        page.add_resource("chat").add_method("POST", integration)
        page.add_resource("result").add_method("GET", integration)
        page.add_resource("history").add_method("GET", integration)  # the conversation after a page refresh
        page.add_resource("new").add_method("POST", integration)  # "New chat"
        page.add_resource("chats").add_method("GET", integration)  # Earlier chats
        page.add_resource("open").add_method("POST", integration)
        approval = page.add_resource("approval")  # the Jira approval page's data (GET) and decision (POST)
        approval.add_method("GET", integration)
        approval.add_method("POST", integration)
        CfnOutput(self, "WebUrl", value=f"{api.url}web")
        acl = self._web_acl()
        association = wafv2.CfnWebACLAssociation(
            self, "ApiWaf", web_acl_arn=acl.attr_arn,
            resource_arn=f"arn:aws:apigateway:{self.region}::/restapis/{api.rest_api_id}/stages/prod")
        association.node.add_dependency(api.deployment_stage)

        schedule_role = iam.Role(self, "ScheduleRole", assumed_by=iam.ServicePrincipal(
            "scheduler.amazonaws.com", conditions={"StringEquals": {"aws:SourceAccount": self.account}}))
        jobs.grant_invoke(schedule_role)
        # CMS document alerts every hour (CMS updates the reports at most daily).
        scheduler.CfnSchedule(self, "CmsAlerts", schedule_expression="rate(1 hour)",
                              flexible_time_window=scheduler.CfnSchedule.FlexibleTimeWindowProperty(mode="OFF"),
                              target=scheduler.CfnSchedule.TargetProperty(
                                  arn=jobs.function_arn, role_arn=schedule_role.role_arn, input='{"job": "cms"}',
                                  retry_policy=scheduler.CfnSchedule.RetryPolicyProperty(maximum_retry_attempts=0)))

        for name, value in {"MessagingEndpoint": f"{api.url}api/messages", "CallbackUrl": callback_url,
                            "AgentRuntimeArn": runtime.attr_agent_runtime_arn, "BotSecretArn": bot_secret.secret_arn,
                            "MemoryId": memory.attr_memory_id, "GatewayId": gateway.attr_gateway_identifier,
                            "GatewayArn": gateway.attr_gateway_arn, "GatewayUrl": gateway.attr_gateway_url,
                            "GatewayRoleArn": gateway_role.role_arn, "PolicyEngineId": engine.attr_policy_engine_id,
                            "PolicyMode": policy_mode, "CodeInterpreterId": code.attr_code_interpreter_id,
                            "BrowserId": browser.attr_browser_id, "RelayWorkloadName": self.relay_workload,
                            "SigningKeyArn": signing_key.key_arn, "WebSearch": web_search,
                            "AlarmTopicArn": alarms.topic_arn, "FailedJobsQueueUrl": failed_jobs.queue_url,
                            "TableName": table.table_name, "LogRetentionDays": str(self.log_days),
                            "DataKeyArn": data_key.key_arn,  # setup_agentcore.py puts it on the Runtime's log group
                            "PolicyPrefix": self.under("tandem") + "_"}.items():
            CfnOutput(self, name, value=value)

    def _dashboard(self) -> None:
        """usage, approvals, writes, failures and latency from the audit metrics (namespace Tandem)."""
        def count(action, result, label):
            return cloudwatch.Metric(namespace="Tandem", metric_name="Count", statistic="Sum", period=Duration.hours(1),
                                     dimensions_map={"action": action, "result": result}, label=label)
        board = cloudwatch.Dashboard(self, "Dashboard", dashboard_name=self.dash("tandem-usage"))
        board.add_widgets(
            cloudwatch.GraphWidget(title="Requests", width=12, left=[
                count("relay_message", "accepted", "Teams"), count("web_message", "accepted", "Web chat"),
                count("route_message", "error", "Agent errors")]),
            cloudwatch.GraphWidget(title="Approvals", width=12, left=[
                count("relay_job", "ok", "Jobs done"), count("cancel", "cancelled", "Cancels"),
                count("cms_alert", "sent", "Document alerts sent"), count("cms_fetch", "error", "CMS fetch errors"),
                count("reply", "rejected", "Drafts discarded"), count("sign_in_card", "sent", "Sign-ins asked")]),
            cloudwatch.GraphWidget(title="Model latency (ms, p90)", width=12, left=[cloudwatch.Metric(
                namespace="Tandem", metric_name="LatencyMs", statistic="p90", period=Duration.hours(1),
                dimensions_map={"action": "model_call", "result": "ok"})]),
            cloudwatch.GraphWidget(title="Safety", width=12, left=[
                count("claimed_card", "replaced", "Claims replaced"), count("admin_settings", "error", "Admin read errors"),
                count("relay_job", "timeout", "Timeouts")]))

    def _function(self, construct_id, name, handler, code, env, timeout, key) -> lambda_.Function:
        log_group = logs.LogGroup(self, f"{construct_id}Logs", log_group_name=f"/aws/lambda/{name}",
                                  retention=self.log_retention, encryption_key=key,
                                  removal_policy=RemovalPolicy.DESTROY)
        in_vpc = {"vpc": self.vpc, "vpc_subnets": ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS),
                  "security_groups": [self.workload_sg]}
        return lambda_.Function(self, construct_id, function_name=name, runtime=lambda_.Runtime.PYTHON_3_13,
                                architecture=lambda_.Architecture.ARM_64, handler=handler, code=code,
                                environment=env, environment_encryption=key, timeout=timeout, memory_size=512,
                                log_group=log_group, **in_vpc)

    # ---------------- naming and network ----------------
    def dash(self, base: str) -> str:
        return f"{base}-{self.suffix}" if self.suffix else base

    def under(self, base: str) -> str:
        return f"{base}_{self.suffix}" if self.suffix else base

    def _runtime_network(self) -> agentcore.CfnRuntime.NetworkConfigurationProperty:
        private = self.vpc.select_subnets(subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS).subnet_ids
        return agentcore.CfnRuntime.NetworkConfigurationProperty(
            network_mode="VPC", network_mode_config=agentcore.CfnRuntime.VpcConfigProperty(
                security_groups=[self.workload_sg.security_group_id], subnets=private))

    def _network(self) -> tuple[ec2.Vpc, ec2.SecurityGroup]:
        """private subnets, AWS services over PrivateLink, one NAT for Microsoft endpoints,
        DNS Firewall allowlist (mode from context dnsFirewallAction: ALERT logs only, BLOCK enforces)."""
        # ponytail: one NAT gateway (single exit, single-AZ dependency).
        # Upgrade path for production: nat_gateways=len(self.vpc_zones).
        vpc = ec2.Vpc(self, "Vpc", availability_zones=self.vpc_zones, nat_gateways=1,
                      ip_addresses=ec2.IpAddresses.cidr(self.vpc_cidr),
                      subnet_configuration=[
                          ec2.SubnetConfiguration(name="public", subnet_type=ec2.SubnetType.PUBLIC, cidr_mask=24),
                          ec2.SubnetConfiguration(name="private", subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS,
                                                  cidr_mask=20)])
        sg = ec2.SecurityGroup(self, "WorkloadSg", vpc=vpc, allow_all_outbound=False,
                               description="Tandem Lambdas and Runtime: HTTPS out only")
        sg.add_egress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(443), "HTTPS to endpoints and the NAT exit")
        endpoint_sg = ec2.SecurityGroup(self, "EndpointSg", vpc=vpc, allow_all_outbound=False,
                                        description="PrivateLink endpoints: HTTPS from Tandem workloads")
        endpoint_sg.add_ingress_rule(sg, ec2.Port.tcp(443), "Tandem workloads")
        for service in (ec2.GatewayVpcEndpointAwsService.DYNAMODB, ec2.GatewayVpcEndpointAwsService.S3):
            vpc.add_gateway_endpoint(f"{service.name.split('.')[-1].capitalize()}Endpoint", service=service)
        for name in INTERFACE_ENDPOINTS:
            vpc.add_interface_endpoint(
                "Ep" + "".join(part.capitalize() for part in name.replace("-", ".").split(".")),
                service=ec2.InterfaceVpcEndpointService(f"com.amazonaws.{self.region}.{name}", 443),
                private_dns_enabled=True, security_groups=[endpoint_sg], open=False,
                subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS))
        # BLOCK by default: only allowlisted names resolve. ALERT (log only) is for troubleshooting a new environment.
        action = str(self.node.try_get_context("dnsFirewallAction") or "BLOCK")
        if action not in ("ALERT", "BLOCK"):
            raise ValueError("dnsFirewallAction must be ALERT or BLOCK")
        self.dns_names = [*ALLOWED_DOMAINS, *aws_domains(self.region), *sharepoint_domains(
            str(self.node.try_get_context("sharepointTenant") or ""))]
        allowed = self.dns_allowed = resolver.CfnFirewallDomainList(
            self, "AllowedDomains", name=self.dash("tandem-allowed"), domains=self.dns_names)
        everything = resolver.CfnFirewallDomainList(self, "AllDomains", name=self.dash("tandem-everything"),
                                                    domains=["*"])
        rules = resolver.CfnFirewallRuleGroup(self, "DnsFirewall", name=self.dash("tandem-dns"), firewall_rules=[
            resolver.CfnFirewallRuleGroup.FirewallRuleProperty(
                action="ALLOW", firewall_domain_list_id=allowed.attr_id, priority=100,
                # Microsoft hosts are CNAMEs to Traffic Manager / Front Door names; without this every alias in the
                # chain is checked on its own and the allowed domains are flagged (seen in the copy's query logs).
                firewall_domain_redirection_action="TRUST_REDIRECTION_DOMAIN"),
            resolver.CfnFirewallRuleGroup.FirewallRuleProperty(
                action=action, firewall_domain_list_id=everything.attr_id, priority=200,
                **({"block_response": "NXDOMAIN"} if action == "BLOCK" else {}))])
        resolver.CfnFirewallRuleGroupAssociation(self, "DnsFirewallVpc", firewall_rule_group_id=rules.attr_id,
                                                 vpc_id=vpc.vpc_id, priority=101, name=self.dash("tandem-dns"))
        query_logs = logs.LogGroup(self, "DnsQueryLogs", retention=self.log_retention, encryption_key=self.data_key,
                                   removal_policy=RemovalPolicy.DESTROY)
        # Flow logs record every connection, including one to a literal IP address that DNS filtering can't see.
        flow_logs = logs.LogGroup(self, "VpcFlowLogs", retention=self.log_retention, encryption_key=self.data_key,
                                  removal_policy=RemovalPolicy.DESTROY)
        vpc.add_flow_log("FlowLogs", destination=ec2.FlowLogDestination.to_cloud_watch_logs(flow_logs),
                         traffic_type=ec2.FlowLogTrafficType.ALL)
        qlc = resolver.CfnResolverQueryLoggingConfig(self, "DnsQueryLogging", name=self.dash("tandem-dns"),
                                                     destination_arn=query_logs.log_group_arn)
        resolver.CfnResolverQueryLoggingConfigAssociation(self, "DnsQueryLoggingVpc",
                                                          resolver_query_log_config_id=qlc.attr_id,
                                                          resource_id=vpc.vpc_id)
        return vpc, sg

    def _web_acl(self) -> wafv2.CfnWebACL:
        def managed(name: str, priority: int, excluded: tuple[str, ...] = ()) -> wafv2.CfnWebACL.RuleProperty:
            return wafv2.CfnWebACL.RuleProperty(
                name=name, priority=priority, override_action=wafv2.CfnWebACL.OverrideActionProperty(none={}),
                statement=wafv2.CfnWebACL.StatementProperty(managed_rule_group_statement=wafv2.CfnWebACL.ManagedRuleGroupStatementProperty(
                    vendor_name="AWS", name=name, rule_action_overrides=[
                        wafv2.CfnWebACL.RuleActionOverrideProperty(name=r, action_to_use=wafv2.CfnWebACL.RuleActionProperty(count={}))
                        for r in excluded] or None)),
                visibility_config=self._visibility(name))
        rate = wafv2.CfnWebACL.RuleProperty(
            name="RateLimit", priority=0, action=wafv2.CfnWebACL.RuleActionProperty(block={}),
            statement=wafv2.CfnWebACL.StatementProperty(rate_based_statement=wafv2.CfnWebACL.RateBasedStatementProperty(
                limit=2000, aggregate_key_type="IP")),  # Bot Connector shares Microsoft egress IPs: keep it high
            visibility_config=self._visibility("RateLimit"))
        return wafv2.CfnWebACL(
            self, "WebAcl", name=self.dash("tandem-api"), scope="REGIONAL", default_action=wafv2.CfnWebACL.DefaultActionProperty(allow={}),
            visibility_config=self._visibility(self.dash("tandem-api")),
            rules=[rate, managed("AWSManagedRulesAmazonIpReputationList", 1),
                   # Teams activities with card data can exceed the common rule set's 8 KB body limit.
                   managed("AWSManagedRulesCommonRuleSet", 2, ("SizeRestrictions_BODY",)),
                   managed("AWSManagedRulesKnownBadInputsRuleSet", 3)])

    def _web_search_target(self, gateway, gateway_role) -> None:
        role_policy = iam.Policy(self, "WebSearchAccess", statements=[iam.PolicyStatement(
            actions=["bedrock-agentcore:InvokeWebSearch"],
            resources=[f"arn:aws:bedrock-agentcore:{self.region}:aws:tool/web-search.v1"])])
        gateway_role.attach_inline_policy(role_policy)
        web_target = agentcore.CfnGatewayTarget(
            self, "WebSearchTarget", name="Web", gateway_identifier=gateway.attr_gateway_identifier,
            description="AgentCore Web Search connector (read only, Amazon-operated index)",
            credential_provider_configurations=[agentcore.CfnGatewayTarget.CredentialProviderConfigurationProperty(
                credential_provider_type="GATEWAY_IAM_ROLE")],
            target_configuration=agentcore.CfnGatewayTarget.TargetConfigurationProperty(
                mcp=agentcore.CfnGatewayTarget.McpTargetConfigurationProperty(
                    connector=agentcore.CfnGatewayTarget.ConnectorTargetConfigurationProperty(
                        source=agentcore.CfnGatewayTarget.ConnectorSourceProperty(connector_id="web-search"),
                        configurations=[agentcore.CfnGatewayTarget.ConnectorConfigurationProperty(
                            name="WebSearch", parameter_values={})]))))
        web_target.node.add_dependency(role_policy)

    def _azp(self, resource):
        """The azp custom-claim check for a Runtime or Gateway JWT authorizer (same shape, two CDK classes)."""
        return resource.CustomClaimValidationTypeProperty(
            # B106: "azp" is the name of a JWT claim, not a password.
            inbound_token_claim_name="azp", inbound_token_claim_value_type="STRING",  # nosec B106
            authorizing_claim_match_value=resource.AuthorizingClaimMatchValueTypeProperty(
                claim_match_operator="EQUALS",
                claim_match_value=resource.ClaimMatchValueTypeProperty(match_value_string=self.client_claims[0])))

    @staticmethod
    def _visibility(name: str) -> wafv2.CfnWebACL.VisibilityConfigProperty:
        # Sampling off: WAF samples keep every header value, Authorization included (logging redaction doesn't
        # apply to samples), so a sample could hold a user's valid bearer token. Metrics stay on.
        return wafv2.CfnWebACL.VisibilityConfigProperty(cloud_watch_metrics_enabled=True, metric_name=name,
                                                        sampled_requests_enabled=False)

    def _arn(self, resource: str) -> str:
        return f"arn:aws:bedrock-agentcore:{self.region}:{self.account}:{resource}"

    def _provider_secret(self, provider: str) -> str:
        return (f"arn:aws:secretsmanager:{self.region}:{self.account}:secret:"
                f"bedrock-agentcore-identity!default/oauth2/{provider}-*")

    def _grant_token_fetch(self, fn: lambda_.Function, workload: agentcore.CfnWorkloadIdentity) -> None:
        """The relay: the user's Tandem API token only. No Graph or Jira provider token."""
        provider = self.providers["microsoft"]
        workload_arn = self._arn(f"workload-identity-directory/default/workload-identity/{self.vault_workload}")
        fn.add_to_role_policy(iam.PolicyStatement(
            actions=["bedrock-agentcore:GetWorkloadAccessTokenForUserId"],
            resources=[self._arn("workload-identity-directory/default"), workload_arn]))
        actions = ["bedrock-agentcore:GetResourceOauth2Token"]
        if self.vault_workload == self.relay_workload:
            actions.append("bedrock-agentcore:CompleteResourceTokenAuth")
        fn.add_to_role_policy(iam.PolicyStatement(
            actions=actions,
            resources=[self._arn("token-vault/default"),
                       self._arn(f"token-vault/default/oauth2credentialprovider/{provider}"),
                       self._arn("workload-identity-directory/default"), workload_arn]))
        fn.add_to_role_policy(iam.PolicyStatement(actions=["secretsmanager:GetSecretValue"],
                                                  resources=[self._provider_secret(provider)]))
        fn.node.add_dependency(workload)

    def _grant_gateway(self, role: iam.Role, approvals: lambda_.Function, data_key: kms.Key, engine_arn: str) -> None:
        """Gateway service role: Policy evaluation, temporal policies, outbound OAuth for Graph and Jira,
        the Approvals target."""
        providers = list(self.providers.values())
        # The gateway id starts with its name; the ARN is not known before the gateway exists (it needs this role).
        gateway_arns = self._arn(f"gateway/{self.gateway_name}-*")
        for statement in [
            # Required for a gateway with a policy engine (AgentCore devguide, policy-permissions).
            iam.PolicyStatement(actions=["bedrock-agentcore:GetPolicyEngine"], resources=[engine_arn]),
            iam.PolicyStatement(actions=["bedrock-agentcore:AuthorizeAction", "bedrock-agentcore:PartiallyAuthorizeActions"],
                                resources=[engine_arn, gateway_arns]),
            # ForJWT: with Entra JWT inbound, the Gateway gets a workload token bound to the caller's JWT before
            # the on-behalf-of exchange (seen denied in CloudTrail without it).
            iam.PolicyStatement(actions=["bedrock-agentcore:GetWorkloadAccessToken",
                                         "bedrock-agentcore:GetWorkloadAccessTokenForJWT"],
                                resources=[self._arn("workload-identity-directory/default"),
                                           self._arn(f"workload-identity-directory/default/workload-identity/{self.gateway_name}-*")]),
            iam.PolicyStatement(actions=["bedrock-agentcore:GetResourceOauth2Token"],
                                resources=[self._arn("token-vault/default"),
                                           self._arn("workload-identity-directory/default"),
                                           self._arn(f"workload-identity-directory/default/workload-identity/{self.gateway_name}-*")]
                                + [self._arn(f"token-vault/default/oauth2credentialprovider/{p}") for p in providers]),
            iam.PolicyStatement(actions=["secretsmanager:GetSecretValue"],
                                resources=[self._provider_secret(p) for p in providers]),
            iam.PolicyStatement(actions=["lambda:InvokeFunction"], resources=[approvals.function_arn]),
            # P5 guardrail forbid. InvokeGuardrailChecks takes inline checks and names no
            # guardrail resource, so there is no ARN to scope it to.
            iam.PolicyStatement(actions=["bedrock:InvokeGuardrailChecks"], resources=["*"]),
        ]:
            role.add_to_policy(statement)
        data_key.grant_encrypt_decrypt(role)

    def _grant_agent(self, role, memory, code, gateway, gateway_arn: str | None, browser=None) -> None:
        """Runtime execution role. Never GetWorkloadAccessTokenForUserId or ForJWT, never kms:Sign."""
        region, account = self.region, self.account
        profile = f"arn:aws:bedrock:{region}:{account}:inference-profile/{self.model_id}"
        base_model = self.model_id.split(".", 1)[1]
        statements = [
            iam.PolicyStatement(actions=["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"],
                                resources=[self.table.table_arn]),
            iam.PolicyStatement(actions=["kms:Verify"], resources=[self.signing_key.key_arn]),
            iam.PolicyStatement(actions=["bedrock-agentcore:CreateEvent", "bedrock-agentcore:GetEvent",
                                         "bedrock-agentcore:ListEvents", "bedrock-agentcore:ListSessions",
                                         "bedrock-agentcore:RetrieveMemoryRecords",
                                         "bedrock-agentcore:ListMemoryRecords"], resources=[memory.attr_memory_arn]),
            iam.PolicyStatement(actions=["bedrock-agentcore:StartCodeInterpreterSession",
                                         "bedrock-agentcore:InvokeCodeInterpreter",
                                         "bedrock-agentcore:StopCodeInterpreterSession",
                                         "bedrock-agentcore:GetCodeInterpreterSession"],
                                resources=[code.attr_code_interpreter_arn]),
            # sessions on this one browser only (no live view, no other browsers).
            *([iam.PolicyStatement(actions=["bedrock-agentcore:StartBrowserSession",
                                            "bedrock-agentcore:StopBrowserSession",
                                            "bedrock-agentcore:GetBrowserSession",
                                            "bedrock-agentcore:ConnectBrowserAutomationStream"],
                                   resources=[browser.attr_browser_arn])] if browser is not None else []),
            # the us. profile in us-east-1, and the model behind it only through that profile.
            iam.PolicyStatement(actions=["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
                                resources=[profile]),
            iam.PolicyStatement(actions=["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
                                resources=[f"arn:aws:bedrock:{r}::foundation-model/{base_model}" for r in INFERENCE_REGIONS],
                                conditions={"StringEquals": {"bedrock:InferenceProfileArn": profile}}),
            iam.PolicyStatement(actions=["bedrock-agentcore:GetWorkloadAccessToken"],
                                resources=[self._arn("workload-identity-directory/default"),
                                           self._arn(f"workload-identity-directory/default/workload-identity/{self.runtime_name}-*")]),
            iam.PolicyStatement(actions=["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                                         "logs:DescribeLogStreams"],
                                resources=[f"arn:aws:logs:{region}:{account}:log-group:/aws/bedrock-agentcore/runtimes/*"]),
            # X-Ray and CloudWatch metrics have no resource-level scope; metrics are limited by namespace.
            iam.PolicyStatement(actions=["xray:PutTraceSegments", "xray:PutTelemetryRecords"], resources=["*"]),
            iam.PolicyStatement(actions=["cloudwatch:PutMetricData"], resources=["*"],
                                conditions={"StringEquals": {"cloudwatch:namespace": "bedrock-agentcore"}}),
        ]
        if gateway_arn:  # identity fallback only: Gateway IAM inbound
            statements.append(iam.PolicyStatement(actions=["bedrock-agentcore:InvokeGateway"], resources=[gateway_arn]))
        # AgentCore Memory checks the customer managed key with DescribeKey as this role (CloudTrail AccessDenied);
        # grant_encrypt_decrypt does not include it, so every Memory retrieval failed.
        statements.append(iam.PolicyStatement(actions=["kms:DescribeKey"], resources=[self.data_key.key_arn]))
        for statement in statements:
            role.add_to_policy(statement)
        self.data_key.grant_encrypt_decrypt(role)
