# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Create or update the AgentCore pieces the CDK stack cannot hold (run after `cdk deploy` and
scripts/setup_identity.py). Idempotent: run it again after changing a spec or a policy file.

1. One Gateway OpenAPI target per curated spec in gateway/openapi/ (target name = the spec's
   info.title), with per-user outbound OAuth: Graph through Microsoft on-behalf-of (TOKEN_EXCHANGE),
   Jira through Atlassian 3LO (AUTHORIZATION_CODE). In identity mode sigv4 (fallback) Graph
   uses 3LO as well. These need the credential provider ARNs, which hold client secrets and so
   are created outside CloudFormation.
2. One Cedar policy per policy/*.cedar file in the Tandem policy engine, after the targets are READY
   (Policy validates the tool names), with FAIL_ON_ANY_FINDINGS.

Names come from the Tandem stack outputs. Environment: TANDEM_JIRA_CLOUD_ID (optional: unset skips the
Jira target and the Jira policies, so Graph flows work before an Atlassian app exists), TANDEM_TENANT_ID (required), TANDEM_MICROSOFT_PROVIDER and TANDEM_ATLASSIAN_PROVIDER (optional, as in
scripts/setup_identity.py), TANDEM_IDENTITY_MODE (optional, the CDK context identityMode).

Checked against aws-cdk-lib 2.272: CfnGatewayTarget, CfnPolicy and CfnOAuth2CredentialProvider exist,
but they stay here. A provider in CloudFormation would need its client secret in the template or a
pre-filled secret; a Jira 3LO target sits in CREATE_PENDING_AUTH until the first user connects, which
a stack create may not accept (to verify); and FAIL_ON_ANY_FINDINGS policy validation needs the
targets READY first.
Nothing secret is read or printed.
Run: uv run python scripts/setup_agentcore.py [--dry-run]
"""
from __future__ import annotations

import os
import re
import sys
import time
from threading import Event
from pathlib import Path

import yaml

REGION, STACK = "us-east-1", "Tandem"
POLICY_PREFIX = "tandem_"  # policy names are unique per account, not per engine
ROOT = Path(__file__).resolve().parent.parent
GRAPH = "https://graph.microsoft.com/"
# Delegated scopes per target. Admin consent is on the Tandem API app registration.
SCOPES = {
    "GraphMail": ["Mail.ReadWrite", "Mail.Send", "MailboxSettings.Read"],
    "GraphCalendar": ["Calendars.ReadWrite"],
    "GraphPeople": ["People.Read", "User.ReadBasic.All"],
    "GraphTeams": ["Chat.Read", "ChatMessage.Send", "ChannelMessage.Send", "Team.ReadBasic.All",
                   "Channel.ReadBasic.All"],
    "GraphSearch": ["Mail.Read", "Chat.Read", "Files.Read.All", "Calendars.Read"],
    "GraphFiles": ["Files.ReadWrite"],
    "JiraIssues": ["read:jira-work", "write:jira-work", "read:jira-user", "offline_access"],
}
WAIT_SECONDS = 300


def need(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        sys.exit(f"Missing environment variable {name}")
    return value


def stack_outputs(cloudformation) -> dict[str, str]:
    stack = cloudformation.describe_stacks(StackName=STACK)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def pages(call, key: str, **kwargs) -> list[dict]:
    items, token = [], None
    while True:
        page = call(**kwargs, **({"nextToken": token} if token else {}))
        items += page.get(key, [])
        token = page.get("nextToken")
        if not token:
            return items


def spec_targets(jira_cloud_id: str) -> list[tuple[str, str]]:
    """(target name, OpenAPI text) for every curated spec; no Jira cloud id means no Jira target."""
    found = []
    for path in sorted((ROOT / "gateway" / "openapi").glob("*.yaml")):
        text = path.read_text().replace("{{JIRA_CLOUD_ID}}", jira_cloud_id)
        title = yaml.safe_load(text)["info"]["title"]
        if jira_cloud_id or not title.startswith("Jira"):
            found.append((title, text))
    return found


def credential(target: str, providers: dict[str, str], identity_mode: str, return_url: str) -> dict:
    if target.startswith("Graph"):
        grant = "TOKEN_EXCHANGE" if identity_mode == "user-jwt" else "AUTHORIZATION_CODE"
        provider, scopes = providers["microsoft"], [GRAPH + s for s in SCOPES[target]]
    else:
        grant, provider, scopes = "AUTHORIZATION_CODE", providers["atlassian"], SCOPES[target]
    oauth = {"providerArn": provider, "scopes": scopes, "grantType": grant}
    if grant == "AUTHORIZATION_CODE":
        oauth["defaultReturnUrl"] = return_url
    return {"credentialProviderType": "OAUTH", "credentialProvider": {"oauthCredentialProvider": oauth}}


def upsert_targets(control, gateway_id: str, targets: list[tuple[str, str]], creds: dict[str, dict],
                   dry_run: bool) -> list[str]:
    existing = {t["name"]: t["targetId"] for t in pages(control.list_gateway_targets, "items",
                                                        gatewayIdentifier=gateway_id)}
    ids = []
    for name, text in targets:
        request = {"gatewayIdentifier": gateway_id, "name": name,
                   "targetConfiguration": {"mcp": {"openApiSchema": {"inlinePayload": text}}},
                   "credentialProviderConfigurations": [creds[name]],
                   "description": f"Tandem curated {name} operations (gateway/openapi)"}
        verb = "update" if name in existing else "create"
        print(f"{verb} target {name}")
        if dry_run:
            continue
        if name in existing:
            control.update_gateway_target(targetId=existing[name], **request)
            ids.append(existing[name])
        else:
            ids.append(control.create_gateway_target(**request)["targetId"])
    return ids


def wait_ready(control, gateway_id: str, target_ids: list[str]) -> None:
    deadline = time.monotonic() + WAIT_SECONDS
    for target_id in target_ids:
        while True:
            status = control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"]
            if status == "READY" or status.endswith("PENDING_AUTH"):  # 3LO targets wait for the first user
                break
            if status.endswith(("FAILED", "UNSUCCESSFUL")) or time.monotonic() > deadline:
                sys.exit(f"Gateway target {target_id} is {status}; fix it before adding policies")
            # Intentional: polls the Gateway target status until READY; bounded by `deadline`.
            Event().wait(5)


IGNORE_FINDINGS = "// validation: IGNORE_ALL_FINDINGS"
JIRA_ACTION_LINE = re.compile(r'^\s*AgentCore::Action::"JiraIssues___\w+",?\n', re.M)


def without_jira(statement: str) -> str | None:
    """Drop Jira actions from `action in [...]` lists; None when the policy is about a Jira action itself.
    Policy validation rejects tool names that no target provides, so these cannot stay while Jira is off."""
    statement = re.sub(r",(\s*\])", r"\1", JIRA_ACTION_LINE.sub("", statement))
    return None if "JiraIssues___" in statement else statement


def policy_files(gateway_arn: str, tenant_id: str, jira: bool = True, web_search: bool = False) -> list[tuple[str, str]]:
    found = []
    for path in sorted((ROOT / "policy").glob("*.cedar")):
        if "web-search" in path.stem and not web_search:  # the Web target exists only where the stack adds it
            continue
        statement = path.read_text().replace("{{GATEWAY_ARN}}", gateway_arn).replace("{{TENANT_ID}}", tenant_id)
        if not jira and (statement := without_jira(statement)) is None:
            continue
        if "{{" in statement:
            sys.exit(f"{path.name} has an unfilled placeholder")
        found.append((POLICY_PREFIX + re.sub(r"[^A-Za-z0-9]", "_", path.stem), statement))
    return found


def upsert_policies(control, engine_id: str, policies: list[tuple[str, str]], mode: str, dry_run: bool) -> None:
    listed = list(pages(control.list_policies, "policies", policyEngineId=engine_id))
    existing = {p["name"]: p["policyId"] for p in listed}
    failed = {p["name"] for p in listed if str(p.get("status", "")).endswith("FAILED")}
    enforcement = "ACTIVE" if mode == "ENFORCE" else "LOG_ONLY"
    for name, statement in policies:
        # Temporal and Guardrails conditions are Dogwood, which CreatePolicy takes under `policy`, not `cedar`.
        language = "policy" if re.search(r"\bwhen\s+(temporal|guardrails)\b", statement) else "cedar"
        # A file opts out of the analyzer's over-permissive/over-restrictive findings only with a stated reason.
        validation = "IGNORE_ALL_FINDINGS" if IGNORE_FINDINGS in statement else "FAIL_ON_ANY_FINDINGS"
        common = {"policyEngineId": engine_id, "definition": {language: {"statement": statement}},
                  "validationMode": validation, "enforcementMode": enforcement}
        print(f"{'update' if name in existing else 'create'} policy {name} ({enforcement})")
        if dry_run:
            continue
        if name in failed:  # a rule the analyzer rejected can't be updated into shape: replace it
            control.delete_policy(policyEngineId=engine_id, policyId=existing.pop(name))
            wait_gone(control, engine_id, name)
        if name in existing:
            control.update_policy(policyId=existing[name], **common)
        else:
            control.create_policy(name=name, **common)
    if not dry_run:
        wait_policies(control, engine_id, [name for name, _ in policies])


def wait_gone(control, engine_id: str, name: str, seconds: int = 120) -> None:
    deadline = time.monotonic() + seconds
    while any(p["name"] == name for p in pages(control.list_policies, "policies", policyEngineId=engine_id)):
        if time.monotonic() > deadline:
            sys.exit(f"policy {name} is still being deleted; run setup again shortly")
        # Intentional: waits for the old policy to finish deleting; bounded by `deadline`.
        Event().wait(3)


def wait_policies(control, engine_id: str, names: list[str], seconds: int = 900) -> None:
    """A rule is only in force once ACTIVE. CreatePolicy returns before the analyzer has checked it, so a rejected
    rule (CREATE_FAILED, UPDATE_FAILED) would otherwise look like success and its tools be denied by default."""
    deadline = time.monotonic() + seconds
    while True:
        status = {p["name"]: p for p in pages(control.list_policies, "policies", policyEngineId=engine_id)
                  if p["name"] in names}
        bad = [n for n, p in status.items() if str(p.get("status", "")).endswith("FAILED")]
        if bad:
            for n in bad:
                reasons = control.get_policy(policyEngineId=engine_id, policyId=status[n]["policyId"]).get(
                    "statusReasons", [])
                print(f"policy {n} is {status[n]['status']}: {'; '.join(reasons)[:400]}")
            sys.exit("some policies were rejected; fix them and run setup again")
        if all(status.get(n, {}).get("status") == "ACTIVE" for n in names):
            print(f"all {len(names)} policies ACTIVE")
            return
        if time.monotonic() > deadline:
            sys.exit("policies did not become ACTIVE in time: " +
                     ", ".join(f"{n}={status.get(n, {}).get('status', 'missing')}" for n in names))
        # Intentional: polls policy status until ACTIVE; bounded by `deadline`.
        Event().wait(5)


def main(argv: list[str]) -> None:
    import boto3
    dry_run = "--dry-run" in argv
    control = boto3.client("bedrock-agentcore-control", region_name=REGION)
    out = stack_outputs(boto3.client("cloudformation", region_name=REGION))
    identity_mode = os.environ.get("TANDEM_IDENTITY_MODE", "user-jwt")
    jira_cloud_id = os.environ.get("TANDEM_JIRA_CLOUD_ID", "")
    if not jira_cloud_id:
        print("TANDEM_JIRA_CLOUD_ID not set: skipping the Jira target and Jira policies")
    names = (("microsoft", "TANDEM_MICROSOFT_PROVIDER", "tandem-microsoft"),
             ("atlassian", "TANDEM_ATLASSIAN_PROVIDER", "tandem-atlassian"))[:2 if jira_cloud_id else 1]
    providers = {key: control.get_oauth2_credential_provider(name=os.environ.get(var, default))["credentialProviderArn"]
                 for key, var, default in names}
    targets = spec_targets(jira_cloud_id)
    creds = {name: credential(name, providers, identity_mode, out["CallbackUrl"]) for name, _ in targets}
    ids = upsert_targets(control, out["GatewayId"], targets, creds, dry_run)
    if not dry_run:
        wait_ready(control, out["GatewayId"], ids)
    upsert_policies(control, out["PolicyEngineId"], policy_files(out["GatewayArn"], need("TANDEM_TENANT_ID"), bool(jira_cloud_id), out.get("WebSearch") == "on"),
                    out.get("PolicyMode", "ENFORCE"), dry_run)
    if not dry_run:  # AgentCore creates the Runtime's log group itself: set its retention and the stack's data key here
        runtime_id = out["AgentRuntimeArn"].rsplit("/", 1)[-1]
        group, logs_client = f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT", boto3.client("logs", region_name=REGION)
        logs_client.put_retention_policy(logGroupName=group, retentionInDays=int(out.get("LogRetentionDays", "30")))
        if out.get("DataKeyArn"):
            logs_client.associate_kms_key(logGroupName=group, kmsKeyId=out["DataKeyArn"])
    print("Done. Jira targets may show CREATE_PENDING_AUTH until the first user connects Jira.")


if __name__ == "__main__":
    main(sys.argv[1:])
