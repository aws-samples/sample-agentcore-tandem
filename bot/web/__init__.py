# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Tandem web chat: the page, its static files, and the Entra access-token check for /web/chat and
/web/result. Served by the relay Lambda behind the same REST API and AWS WAF as the Teams routes.

Who can use it: employees of the configured tenant only. The browser signs in with MSAL (authorization code with
PKCE) and sends an access token for the Tandem API. Every data call is checked here: RS256 signature against the
tenant's published Entra keys, issuer, audience, expiry, tenant, the requesting client (azp = the Tandem API app)
and a GUID object id. Anything else is 401 with a WWW-Authenticate: Bearer header (fail closed, also when the
relay is not configured). The page itself is a public shell: it holds no data and only the public client id and
tenant id (both are visible in any Entra sign-in URL).

The access token only proves who the browser user is. Tandem then uses the same AgentCore Identity token vault as
Teams (tokens stay in AWS, decision Q11), so a user who signed in through the Teams card is not asked again.
"""
from __future__ import annotations

import html
import json
import re
from pathlib import Path

import jwt

STATIC_DIR = Path(__file__).resolve().parent / "static"
# Fixed names only: the route serves nothing outside this map (no path from the request reaches the file system).
STATIC = {
    "app.js": "application/javascript; charset=utf-8",
    "app.css": "text/css; charset=utf-8",
    "md.js": "application/javascript; charset=utf-8",
    "msal-browser-4.30.0.min.js": "application/javascript; charset=utf-8",
    "adaptivecards-3.0.6.min.js": "application/javascript; charset=utf-8",
}
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
CLOCK_SKEW_SECONDS = 300
# Scripts and styles only from this origin; network only to this origin and Entra sign-in; no framing.
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self' https://login.microsoftonline.com; frame-src https://login.microsoftonline.com; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
SECURITY_HEADERS = {"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer", "Strict-Transport-Security": "max-age=31536000",
                    "X-Frame-Options": "DENY"}
UNAUTHORIZED_HEADERS = {"WWW-Authenticate": 'Bearer realm="tandem", error="invalid_token"'}


class WebUnauthorized(Exception):
    pass


def client_id(settings) -> str:
    return settings.tandem_api_audience.removeprefix("api://")


def page(settings) -> dict:
    """The chat page. Config is a JSON data block (not executed, so CSP needs no inline script)."""
    cfg = html.escape(json.dumps({"clientId": client_id(settings), "tenantId": settings.tenant_id,
                                  "scope": f"{client_id(settings)}/access_as_user"}), quote=False)
    body = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tandem</title><link rel="stylesheet" href="web/static/app.css"></head>
<body><header><h1>Tandem</h1><span id="who"></span><button id="earlier" hidden>Earlier chats</button><button id="newchat" hidden>New chat</button><button id="signout" hidden>Sign out</button></header>
<main id="chat" aria-live="polite"></main>
<div id="signin" hidden><p>Sign in with your work account to chat with Tandem.</p><button id="signinBtn">Sign in</button></div>
<form id="composer" hidden><textarea id="text" rows="2" maxlength="4000" placeholder="Ask Tandem...  (Enter to send, Shift+Enter for a new line)" aria-label="Message"></textarea>
<button type="submit">Send</button></form>
<script id="cfg" type="application/json">{cfg}</script>
<script src="web/static/msal-browser-4.30.0.min.js"></script>
<script src="web/static/adaptivecards-3.0.6.min.js"></script>
<script src="web/static/md.js"></script>
<script src="web/static/app.js"></script></body></html>"""
    return {"statusCode": 200, "headers": {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
                                           **SECURITY_HEADERS}, "body": body}


def static(name: str) -> dict:
    if name not in STATIC:
        return {"statusCode": 404, "headers": {"Content-Type": "text/plain"}, "body": "Not found"}
    versioned = re.search(r"-\d+\.\d+\.\d+\.min\.js$", name) is not None
    return {"statusCode": 200, "body": (STATIC_DIR / name).read_text(),
            "headers": {"Content-Type": STATIC[name], "X-Content-Type-Options": "nosniff",
                        "Cache-Control": "public, max-age=31536000, immutable" if versioned else "no-cache"}}


class EntraAccessTokens:
    """Verifies the browser's Tandem API access token and returns the user's Entra object id."""

    def __init__(self, settings, keys=None):
        self.settings = settings
        base = f"https://login.microsoftonline.com/{settings.tenant_id}"
        self.issuer = f"{base}/v2.0"
        self.client = client_id(settings)
        self.keys = keys or jwt.PyJWKClient(f"{base}/discovery/v2.0/keys", cache_keys=True, lifespan=3600, timeout=5)

    def user(self, auth_header: str) -> str:
        if not self.settings.tenant_id or not GUID.match(self.client):
            raise WebUnauthorized("web sign-in is not configured")
        if not auth_header.startswith("Bearer "):
            raise WebUnauthorized("missing bearer token")
        token = auth_header.removeprefix("Bearer ").strip()
        try:
            key = self.keys.get_signing_key_from_jwt(token)
            claims = jwt.decode(token, key.key, algorithms=["RS256"], audience=[self.client, f"api://{self.client}"],
                                issuer=self.issuer, leeway=CLOCK_SKEW_SECONDS,
                                options={"require": ["exp", "iss", "aud", "tid", "oid", "azp"]})
        except Exception as err:  # signature, claims, key fetch: all fail closed
            raise WebUnauthorized(type(err).__name__) from err
        if claims["tid"] != self.settings.tenant_id or claims["azp"] != self.client or not GUID.match(str(claims["oid"])):
            raise WebUnauthorized("token is not from this tenant's Tandem web client")
        return str(claims["oid"])
