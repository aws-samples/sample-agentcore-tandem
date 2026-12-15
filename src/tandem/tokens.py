# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""The user's Tandem API token from the AgentCore Identity token vault (relay side).

The relay has its own workload identity. For a Teams user it asserts the user id (the verified
`aadObjectId`), gets a workload access token for that user, then asks the vault for the user's
Entra token for the Tandem API scope (USER_FEDERATION). No token yet: the vault returns an
authorization URL and a session URI, and the relay posts the sign-in card (flow F3).
Tokens are never logged.
"""
from __future__ import annotations
import base64
import json

import time

import jwt

# AgentCore refuses a token with under a minute left ("Ineffectual token, will expire within the next minute"), and
# the vault refreshes only after expiry. A token with less than this left is waited out, then fetched again.
MIN_TOKEN_SECONDS = 120


class SignInRequired(Exception):
    def __init__(self, url: str, session_uri: str):
        super().__init__("sign-in required")
        self.url, self.session_uri = url, session_uri


class TokenMismatch(Exception):
    """The vault returned a token for another user or tenant."""


def claims(token: str) -> dict:
    """Claims of a token that a trusted party already verified (the vault over TLS, or the Runtime
    JWT authorizer). Never use this on a token straight from a client."""
    jwt.get_unverified_header(token)  # raises jwt.DecodeError unless this is a JWT
    payload = token.split(".")[1]
    try:
        found = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except ValueError as err:
        raise jwt.DecodeError("Invalid payload string") from err
    if not isinstance(found, dict):
        raise jwt.DecodeError("Invalid payload string: must be a json object")
    return found


class TandemTokens:
    def __init__(self, client, settings, sleep=time.sleep, clock=time.time):
        self.client = client  # boto3 "bedrock-agentcore"
        self.settings = settings
        self.sleep, self.clock = sleep, clock

    def get(self, user_id: str) -> str:
        """The user's Tandem API token with at least MIN_TOKEN_SECONDS left.
        ponytail: waits out a near-expiry token (up to MIN_TOKEN_SECONDS, at most once per token lifetime) because
        the vault has no minimum-validity option. Upgrade path: an early-refresh option in AgentCore Identity."""
        token = self._fetch(user_id)
        left = int(claims(token).get("exp", 0)) - self.clock()
        if left < MIN_TOKEN_SECONDS:
            self.sleep(max(0, left) + 5)
            token = self._fetch(user_id)
        return token

    def _fetch(self, user_id: str) -> str:
        wat = self.client.get_workload_access_token_for_user_id(
            workloadName=self.settings.relay_workload_name, userId=user_id)["workloadAccessToken"]
        result = self.client.get_resource_oauth2_token(
            workloadIdentityToken=wat, resourceCredentialProviderName=self.settings.tandem_api_provider,
            scopes=self.settings.tandem_api_scopes, oauth2Flow="USER_FEDERATION",
            resourceOauth2ReturnUrl=self.settings.token_return_url or self.settings.callback_url)
        token = result.get("accessToken")
        if not token:
            if not result.get("authorizationUrl") or not result.get("sessionUri"):
                raise RuntimeError("token vault returned neither a token nor an authorization URL")
            raise SignInRequired(result["authorizationUrl"], result["sessionUri"])
        found = claims(token)
        if found.get("oid") != user_id or found.get("tid") != self.settings.tenant_id:
            raise TokenMismatch("token user or tenant differs from the Teams user")
        return token

    def complete(self, session_uri: str, user_id: str) -> None:
        """Bind the finished sign-in to this user, only after the callback checked the browser user."""
        self.client.complete_resource_token_auth(sessionUri=session_uri, userIdentifier={"userId": user_id})
