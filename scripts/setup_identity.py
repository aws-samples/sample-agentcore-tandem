# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Create or update the two OAuth2 credential providers in AgentCore Identity (us-east-1).

- Microsoft (vendor MicrosoftOauth2), the **Tandem API** app registration: the relay's one-time Entra
  sign-in for the Tandem API scope, and the Gateway's on-behalf-of exchange to Graph.
- Atlassian (vendor AtlassianOauth2): the Gateway's per-user 3LO to Jira.

Run it before `cdk deploy` and again whenever a client secret rotates (idempotent: an existing
provider is updated). It prints each provider's AgentCore callback URL, which goes into the Entra
and Atlassian apps as the redirect URL. The app's own return URL (the relay's GET /oauth/callback)
is set on the relay workload identity by the CDK stack.

Client ids and secrets are read from environment variables only and go straight into the
AgentCore token vault; nothing secret is written to disk or printed.

    TANDEM_MS_CLIENT_ID, TANDEM_MS_CLIENT_SECRET, TANDEM_TENANT_ID   Tandem API app registration (delegated only)
    TANDEM_ATLASSIAN_CLIENT_ID, TANDEM_ATLASSIAN_CLIENT_SECRET      Atlassian developer console OAuth 2.0 (3LO) app
                                                                (optional: unset skips the Atlassian provider)
    TANDEM_MICROSOFT_PROVIDER, TANDEM_ATLASSIAN_PROVIDER            optional names (defaults tandem-microsoft, tandem-atlassian;
                                                                must match the CDK context tandemApiProvider, atlassianProvider)

Run: uv run python scripts/setup_identity.py
"""
from __future__ import annotations

import os
import sys

REGION = "us-east-1"


def need(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        sys.exit(f"Missing environment variable {name}")
    return value


def providers() -> list[tuple[str, str, dict]]:
    """(name, vendor, oauth2ProviderConfigInput) for Microsoft, plus Atlassian when its client id is set."""
    found = [
        (os.environ.get("TANDEM_MICROSOFT_PROVIDER", "tandem-microsoft"), "MicrosoftOauth2",
         {"microsoftOauth2ProviderConfig": {"clientId": need("TANDEM_MS_CLIENT_ID"),
                                            "clientSecret": need("TANDEM_MS_CLIENT_SECRET"),
                                            "tenantId": need("TANDEM_TENANT_ID")}})]
    if os.environ.get("TANDEM_ATLASSIAN_CLIENT_ID"):
        found.append(
        (os.environ.get("TANDEM_ATLASSIAN_PROVIDER", "tandem-atlassian"), "AtlassianOauth2",
         {"atlassianOauth2ProviderConfig": {"clientId": need("TANDEM_ATLASSIAN_CLIENT_ID"),
                                            "clientSecret": need("TANDEM_ATLASSIAN_CLIENT_SECRET")}}))
    return found


def upsert(client, name: str, vendor: str, config: dict) -> str:
    """Create the provider, or update it when it exists. Returns the AgentCore callback URL."""
    request = {"name": name, "credentialProviderVendor": vendor, "oauth2ProviderConfigInput": config}
    try:
        client.get_oauth2_credential_provider(name=name)
    except client.exceptions.ResourceNotFoundException:
        print(f"create provider {name}")
        return client.create_oauth2_credential_provider(**request)["callbackUrl"]
    print(f"update provider {name}")
    return client.update_oauth2_credential_provider(**request)["callbackUrl"]


def main() -> None:
    import boto3
    client = boto3.client("bedrock-agentcore-control", region_name=REGION)
    for name, vendor, config in providers():
        print(f"  redirect URL to register in the {vendor} app: {upsert(client, name, vendor, config)}")


if __name__ == "__main__":
    main()
