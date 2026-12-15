# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Live smoke test of the deployed path after Teams: vault token -> Runtime -> Gateway -> Graph.

Does what the relay does for one user, from this machine (needs AWS credentials that may call
GetWorkloadAccessTokenForUserId on the relay workload). The user must have signed in once through the
Teams sign-in card. Tokens are never printed: only claim names that matter and HTTP outcomes.

    TANDEM_USER_OID=<Entra object id> AWS_PROFILE=... uv run python scripts/smoke.py [--verbose] ["question"]
By default it prints only statuses and counts. --verbose also prints the agent's answer and error bodies, which can
contain your mail (a subject line); keep that out of shared terminals and CI logs.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
from pathlib import Path
from urllib.parse import quote

import boto3
import httpx
from tandem.tokens import claims

REGION, STACK = "us-east-1", "Tandem"
VERBOSE = "--verbose" in sys.argv
ARGS = [a for a in sys.argv[1:] if a != "--verbose"]
CONTEXT = json.loads((Path(__file__).resolve().parent.parent / "infra" / "cdk.json").read_text())["context"]


def step(name: str, ok: bool, detail: str = "") -> None:
    print(f"[{'PASS' if ok else 'FAIL'}] {name}{': ' + detail if detail else ''}")
    if not ok:
        sys.exit(1)


def user_token(control_out: dict, oid: str) -> str:
    client = boto3.client("bedrock-agentcore", region_name=REGION)
    workload = control_out["RelayWorkloadName"]
    wat = client.get_workload_access_token_for_user_id(workloadName=workload, userId=oid)["workloadAccessToken"]
    audience = CONTEXT["tandemApiAudience"]
    result = client.get_resource_oauth2_token(
        workloadIdentityToken=wat, resourceCredentialProviderName=CONTEXT.get("tandemApiProvider", "tandem-microsoft"),
        scopes=[f"{audience.removeprefix('api://')}/access_as_user", "offline_access"], oauth2Flow="USER_FEDERATION",
        resourceOauth2ReturnUrl=control_out["CallbackUrl"])
    step("vault has a Tandem API token for the user", bool(result.get("accessToken")),
         "" if result.get("accessToken") else "not signed in yet: use the Teams sign-in card once")
    return result["accessToken"]


def check_claims(token: str, oid: str) -> None:
    c = claims(token)  # the token comes from the AgentCore Identity vault over TLS; this only reads claims
    audience = CONTEXT["tandemApiAudience"]
    print(f"       aud={c.get('aud')} azp={c.get('azp')} ver={c.get('ver')} iss={c.get('iss')} scp={c.get('scp')}")
    # The Runtime and Gateway authorizers also require azp = the Tandem API app id (custom claim check).
    step("token was issued to the Tandem API app (azp)", c.get("azp") == audience.removeprefix("api://"))
    step("token is for this user and tenant", c.get("oid") == oid and c.get("tid") == CONTEXT["tenantId"])
    step("token audience is one the authorizers accept", c.get("aud") in (audience, audience.removeprefix("api://")))
    # Authorizers check issuer and audience, not scope. Entra drops access_as_user from scp on a refresh of a token the
    # app requests for itself (seen 2026-11-19), so a missing scope here is a warning, not a failure.
    if "access_as_user" not in str(c.get("scp", "")).split():
        print("[WARN] token scp has no access_as_user (expected after a refresh; authorizers check audience only)")


def invoke_runtime(out: dict, token: str, oid: str, text: str, policy_session: str) -> dict:
    url = (f"https://bedrock-agentcore.{REGION}.amazonaws.com/runtimes/"
           f"{quote(out['AgentRuntimeArn'], safe='')}/invocations?qualifier=DEFAULT")
    payload = {"type": "message", "user_id": oid, "trace_id": f"smoke-{secrets.token_hex(4)}",
               "conversation_id": "smoke", "traceparent": "", "policy_session": policy_session, "text": text,
               "data": {}}
    response = httpx.post(url, json=payload, timeout=120, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/json",
        "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": f"smoke-{secrets.token_hex(20)}"})
    step(f"Runtime answers '{text[:40]}'", response.status_code == 200, f"HTTP {response.status_code} "
         + (response.text[:300] if VERBOSE and response.status_code != 200 else ""))
    body = response.json()
    step("Runtime result has no error", not body.get("error") and not any(
        "failure" in json.dumps(c).lower() for c in body.get("cards", [])), json.dumps(body)[:300] if VERBOSE else "")
    return body


def gateway_calls(out: dict, token: str, policy_session: str) -> None:
    from strands.tools.mcp import MCPClient
    headers = {"Authorization": f"Bearer {token}", "x-amzn-bedrock-agentcore-policy-session-id": policy_session}
    with MCPClient(url=out["GatewayUrl"], headers=headers) as client:
        names = [t.tool_name for t in client.list_tools_sync()]
        step("Gateway lists tools", bool(names), f"{len(names)} tools")
        result = client.call_tool_sync("smoke-1", "GraphMail___listMessages", {"$top": 1, "$select": "subject"})
        text = " ".join(c.get("text", "") for c in result.get("content", []) if isinstance(c, dict))[:300]
        step("Gateway reads Outlook through on-behalf-of and Policy", result.get("status") == "success"
             and not result.get("isError"), text if VERBOSE and result.get("isError") else "")


def main() -> None:
    oid = os.environ.get("TANDEM_USER_OID", "")
    step("TANDEM_USER_OID is set", len(oid) == 36)
    stack = boto3.client("cloudformation", region_name=REGION).describe_stacks(StackName=STACK)["Stacks"][0]
    out = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    token = user_token(out, oid)
    check_claims(token, oid)
    session = f"smoke-{secrets.token_hex(16)}"
    gateway_calls(out, token, session)
    body = invoke_runtime(out, token, oid, "help", session)
    step("help shows the start card", bool(body.get("cards")))
    question = ARGS[0] if ARGS else "What is the subject of my most recent email?"
    body = invoke_runtime(out, token, oid, question, f"smoke-{secrets.token_hex(16)}")
    if VERBOSE:
        print(f"       Tandem said: {body.get('text', '')[:400]}")
    else:
        print(f"       Tandem answered ({len(body.get('text', ''))} characters, {len(body.get('cards', []))} cards); "
              "use --verbose to print it")
    print("All smoke checks passed.")


if __name__ == "__main__":
    main()
