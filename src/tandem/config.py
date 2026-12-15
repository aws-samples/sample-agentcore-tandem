# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Settings for Tandem, read only from environment variables (no secrets in code).
`load()` fails fast with one message naming every missing or invalid variable.
Secret values are never read here: the relay reads the Tandem Bot client secret from
Secrets Manager by ARN, and OAuth client secrets live in the AgentCore Identity token vault.
"""
from __future__ import annotations
import os
from dataclasses import dataclass

# Claude through the us. geographic inference profile (us-east-1, us-east-2, us-west-2).
DEFAULT_MODEL_ID = "us.anthropic.claude-haiku-5-5"  # the same as modelId in infra/cdk.json
# user-jwt is the design; sigv4 is a fallback for callers without a user token.
IDENTITY_MODES = ("user-jwt", "sigv4")
# Write categories an admin can switch off or force to ask first (scripts/admin.py).
WRITE_CATEGORIES = ("save_draft", "create_invite", "post_teams", "jira_ticket", "file_write", "organize_email")
# The only ones a user may set to Allowed (run without a card): their effect stays in the user's own mailbox or
# OneDrive. Invites email every attendee, and Teams posts and Jira tickets reach other people, so those always ask.
# Sending a reply has no setting.
ALLOWED_ACTIONS = ("save_draft", "file_write", "organize_email")
# Header Gateway reads to bind tool calls to one Policy session.
POLICY_SESSION_HEADER = "x-amzn-bedrock-agentcore-policy-session-id"


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Settings:
    region: str
    table_name: str
    memory_id: str
    model_id: str
    bot_app_id: str
    tenant_id: str
    allowed_service_hosts: tuple[str, ...]
    jira_cloud_id: str
    jira_site_url: str
    agent_runtime_arn: str
    bot_secret_arn: str
    gateway_url: str
    signing_key_id: str
    tandem_api_audience: str
    identity_mode: str
    tandem_api_provider: str
    relay_workload_name: str
    callback_url: str
    code_interpreter_id: str
    browser_id: str
    approver_domain: str
    jira_approved_status: str
    jira_rejected_status: str
    allowed_actions: tuple[str, ...] = ALLOWED_ACTIONS
    web_search: str = "off"
    agent_code_version: str = ""
    token_return_url: str = ""
    support_url: str = ""
    admin_table: str = ""
    web_url: str = ""  # the web chat page; the Jira approval link opens it

    @property
    def tandem_api_scopes(self) -> list[str]:
        # GUID form, not api://: the Tandem API app requests a token for itself, and Entra refuses the refresh of such
        # a token unless the resource is the GUID app id (AADSTS90009). With api:// users re-sign-in every hour.
        return [f"{self.tandem_api_audience.removeprefix('api://')}/access_as_user", "offline_access"]


# (field, env var, default). A default of None means required by every component.
_FIELDS: list[tuple[str, str, str | None]] = [
    ("region", "AWS_REGION", "us-east-1"),
    ("table_name", "TANDEM_TABLE_NAME", None),
    ("memory_id", "TANDEM_MEMORY_ID", ""),
    ("model_id", "TANDEM_MODEL_ID", DEFAULT_MODEL_ID),
    ("bot_app_id", "TANDEM_BOT_APP_ID", ""),
    ("tenant_id", "TANDEM_TENANT_ID", ""),
    ("allowed_service_hosts", "TANDEM_ALLOWED_SERVICE_HOSTS", "smba.trafficmanager.net"),
    ("jira_cloud_id", "TANDEM_JIRA_CLOUD_ID", ""),
    ("jira_site_url", "TANDEM_JIRA_SITE_URL", ""),
    ("agent_runtime_arn", "TANDEM_AGENT_RUNTIME_ARN", ""),
    ("bot_secret_arn", "TANDEM_BOT_SECRET_ARN", ""),
    ("gateway_url", "TANDEM_GATEWAY_URL", ""),
    ("signing_key_id", "TANDEM_SIGNING_KEY_ID", ""),
    ("tandem_api_audience", "TANDEM_API_AUDIENCE", ""),
    ("identity_mode", "TANDEM_IDENTITY_MODE", "user-jwt"),
    ("tandem_api_provider", "TANDEM_API_PROVIDER", "tandem-microsoft"),
    ("relay_workload_name", "TANDEM_RELAY_WORKLOAD", "tandem-relay"),
    ("token_return_url", "TANDEM_SIGNIN_RETURN_URL", ""),
    ("support_url", "TANDEM_SUPPORT_URL", ""),
    ("admin_table", "TANDEM_ADMIN_TABLE", ""),
    ("web_url", "TANDEM_WEB_URL", ""),
    ("callback_url", "TANDEM_CALLBACK_URL", ""),
    ("code_interpreter_id", "TANDEM_CODE_INTERPRETER_ID", ""),
    ("browser_id", "TANDEM_BROWSER_ID", ""),  # empty means no browser tasks
    ("approver_domain", "TANDEM_APPROVER_DOMAIN", ""),
    ("web_search", "TANDEM_WEB_SEARCH", "off"),
    ("agent_code_version", "TANDEM_AGENT_CODE_VERSION", ""),
    ("jira_approved_status", "TANDEM_JIRA_APPROVED_STATUS", "Approved"),
    ("jira_rejected_status", "TANDEM_JIRA_REJECTED_STATUS", "Rejected"),
]


def load(required: tuple[str, ...] = (), env: dict[str, str] | None = None) -> Settings:
    """Read settings. `required` names extra fields that must be non-empty for this component."""
    env = os.environ if env is None else env
    values: dict[str, object] = {}
    problems: list[str] = []
    for field, var, default in _FIELDS:
        raw = env.get(var, default if default is not None else "")
        if (default is None or field in required) and not raw:
            problems.append(var)
        values[field] = raw
    if values["identity_mode"] not in IDENTITY_MODES:
        problems.append(f"TANDEM_IDENTITY_MODE (must be one of {', '.join(IDENTITY_MODES)})")
    if not str(values["model_id"]).startswith("us."):
        problems.append("TANDEM_MODEL_ID (must be a us. inference profile)")
    if problems:
        raise ConfigError("Missing or invalid environment variables: " + ", ".join(problems))
    hosts = str(values["allowed_service_hosts"])
    values["allowed_service_hosts"] = tuple(h.strip().lower() for h in hosts.split(",") if h.strip())
    return Settings(**values)  # type: ignore[arg-type]
