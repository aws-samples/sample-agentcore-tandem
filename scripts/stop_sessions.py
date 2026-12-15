# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Stop a user's open AgentCore Runtime sessions (Teams chat and web chat) so the next message starts on current code.

The Runtime keeps a session's microVM warm (idle timeout, up to 8 hours), so a conversation can keep running code from
before a deploy. With a JWT inbound authorizer the stop call is HTTPS with the user's own token (same as the relay).
No tokens are printed.

    TANDEM_USER_OID=<oid> AWS_PROFILE=... uv run python scripts/stop_sessions.py
"""
from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from urllib.parse import quote

import boto3
import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
import smoke  # noqa: E402

REGION, STACK, TABLE = "us-east-1", "Tandem", "tandem-state"


def main() -> None:
    oid = os.environ["TANDEM_USER_OID"]
    stack = boto3.client("cloudformation", region_name=REGION).describe_stacks(StackName=STACK)["Stacks"][0]
    out = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    table = boto3.resource("dynamodb", region_name=REGION).Table(TABLE)
    profile = table.get_item(Key={"pk": f"USER#{oid}", "sk": "PROFILE"}).get("Item") or {}
    conversations = [c for c in (profile.get("conversation_id"), f"web-{oid}") if c]
    token = smoke.user_token(out, oid)
    url = (f"https://bedrock-agentcore.{REGION}.amazonaws.com/runtimes/{quote(out['AgentRuntimeArn'], safe='')}"
           "/stopruntimesession?qualifier=DEFAULT")
    version = os.environ.get("TANDEM_AGENT_CODE_VERSION", "")
    for conversation in conversations:
        base = hashlib.sha256(conversation.encode()).hexdigest()
        for session in {base, f"{base}-{version}"} if version else {base}:
            r = httpx.post(url, json={}, timeout=30, headers={
                "Authorization": f"Bearer {token}", "Content-Type": "application/json",
                "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": session})
            kind = "web" if conversation.startswith("web-") else "teams"
            print(f"{kind} session {session[:12]}...: HTTP {r.status_code}"
                  + ("" if r.status_code < 300 else f" {r.text[:120]}"))


if __name__ == "__main__":
    main()
