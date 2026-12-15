# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Teams relay: AWS Lambda behind a regional REST API with AWS WAF and two routes.

Public surface, gated and fail-closed:
- POST /api/messages: every request must carry a Bot Framework JWT that verifies against
  Microsoft's published OpenID signing keys (RS256, issuer, audience = Tandem Bot app id, expiry,
  `serviceUrl` claim equal to the activity's when the token has one): otherwise 401 and nothing else runs. The signing
  key's endorsements must include the activity's channel (`msteams`): otherwise 403. Only the
  configured tenant, Teams, personal (1:1) chats and allowlisted `serviceUrl` hosts: otherwise 403.
- GET /oauth/callback: completes an AgentCore Identity sign-in only after an Entra OpenID Connect
  check (scope openid profile, PKCE, state, nonce) shows the browser user is the Teams user who started it; anything else gets 400 or 403 and attaches no token.
- GET and POST /web/approval: the Jira approval page. The caller's Entra token is verified like the web chat's, and
  its object id must equal approver_oid in the relay-signed watch (and differ from the requester); any mismatch is
  the same 404. A decision is signed here with the relay key and then run for the requester.

The relay is the approval authority: it signs a decision with the KMS key only its role can
use, after checking the clicker owns the pending action, the action is pending and unexpired, and
the button approves that action. Settings change only from the Settings card.
Flow: verify, send a typing activity, start an async self-invocation, return 200.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from typing import Callable
from urllib.parse import quote, urlencode, urlparse

import boto3
import httpx
import jwt
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from bot import web
from tandem import audit, cards, cms, config, gateway, signing
from tandem import memory
from tandem.memory import session_key
from tandem.state import ALLOWED, ASK, WRITE_ACTIONS, WRITE_CATEGORIES, Store
from tandem.tokens import SignInRequired

OPENID_METADATA = "https://login.botframework.com/v1/.well-known/openidconfiguration"
ISSUER = "https://api.botframework.com"
CLOCK_SKEW_SECONDS = 300
AGENT_TIMEOUT_SECONDS = 60
MAX_BODY_BYTES = 256 * 1024
MAX_VALUE_BYTES = 20_000
MAX_EDIT_CHARS = 6000
CANCEL_WORDS = ("cancel", "stop", "cancel that", "stop that")  # exact phrases only: "cancel my 3pm" is a request
CMS_DOC = re.compile(r"^(?:[LA]\d{5}|\d{2,3}(?:\.\d{1,2}){1,2})$")  # a CMS document id from a card click
NOT_A_TITLE = re.compile(r"^\s*(help|hi|hello|hey|menu|start|cancel|stop)\W*$", re.I)
CMS_CLICKS = ("cms_pause", "cms_resume", "cms_remove")
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
REQUIRED = ("bot_app_id", "tenant_id", "agent_runtime_arn", "bot_secret_arn", "signing_key_id", "callback_url",
            "tandem_api_audience")
HTML_HEADERS = {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'none'", "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer"}


class Unauthorized(Exception):
    pass


class Refused(Exception):
    pass


def _response(status: int, body: dict | None = None, headers: dict | None = None) -> dict:
    return {"statusCode": status, "headers": {"Content-Type": "application/json", "Cache-Control": "no-store",
                                              **(headers or {})}, "body": json.dumps(body or {})}


def _page(status: int, message: str, location: str = "") -> dict:
    """Fixed text only: nothing from the request is echoed into the page."""
    headers = dict(HTML_HEADERS, **({"Location": location} if location else {}))
    return {"statusCode": status, "headers": headers,
            "body": f"<!doctype html><title>Tandem</title><p>{message}</p>"}


def allowed_service_url(url: str, allowed_hosts: tuple[str, ...]) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    return parsed.scheme == "https" and parsed.port in (None, 443) and host in allowed_hosts


def traceparent(activity_id: str) -> str:
    """W3C trace context from the Teams activity id."""
    return f"00-{hashlib.sha256(activity_id.encode()).hexdigest()[:32]}-{secrets.token_hex(8)}-01"


class BotFrameworkKeys:
    """Microsoft's published Bot Framework signing keys, found through the OpenID metadata document."""

    def __init__(self, timeout: float = 5.0):
        self._client: jwt.PyJWKClient | None = None
        self._timeout = timeout

    def get_signing_key_from_jwt(self, token: str):
        if self._client is None:
            metadata = httpx.get(OPENID_METADATA, timeout=self._timeout).raise_for_status().json()
            jwks_uri = metadata["jwks_uri"]
            if urlparse(jwks_uri).scheme != "https" or urlparse(jwks_uri).hostname != "login.botframework.com":
                raise Unauthorized("unexpected jwks_uri")
            self._client = jwt.PyJWKClient(jwks_uri, cache_keys=True, lifespan=3600, timeout=self._timeout)
        return self._client.get_signing_key_from_jwt(token)


def _endorsements(key) -> list:
    data = getattr(key, "_jwk_data", None) or {}  # PyJWK keeps the JWK dict here
    return list(data.get("endorsements") or getattr(key, "endorsements", None) or [])


def verify_token(auth_header: str, activity: dict, bot_app_id: str, keys) -> dict:
    """Fail closed: a bad token raises Unauthorized (401); a key not endorsed for the channel raises Refused (403)."""
    if not bot_app_id or not auth_header.startswith("Bearer "):
        raise Unauthorized("missing bearer token")
    token = auth_header.removeprefix("Bearer ").strip()
    try:
        key = keys.get_signing_key_from_jwt(token)
        claims = jwt.decode(token, key.key, algorithms=["RS256"], audience=bot_app_id, issuer=ISSUER,
                            leeway=CLOCK_SKEW_SECONDS, options={"require": ["exp", "iss", "aud"]})
    except Exception as err:  # signature, claims, key fetch: all fail closed
        raise Unauthorized(type(err).__name__) from err
    service_url = activity.get("serviceUrl", "")
    # Teams tokens for single-tenant bots can omit the serviceUrl claim; when present it must match.
    # Replies only ever go to allowed connector hosts (allowed_service_url), whatever the activity says.
    if not service_url or ("serviceUrl" in claims and claims["serviceUrl"] != service_url):
        raise Unauthorized("serviceUrl claim mismatch")
    if activity.get("channelId") not in _endorsements(key):
        raise Refused("signing key not endorsed for this channel")
    return claims


def build_job(activity: dict, settings: config.Settings) -> dict | None:
    """Validate the activity at the trust boundary and turn it into a job. None = ignore."""
    if activity.get("type") != "message":
        return None
    service_url = activity.get("serviceUrl", "")
    if not allowed_service_url(service_url, settings.allowed_service_hosts):
        raise Refused("serviceUrl host not allowed")
    if activity.get("channelId") != "msteams":
        raise Refused("only Teams is supported")
    conversation = activity.get("conversation") or {}
    tenant = conversation.get("tenantId") or activity.get("channelData", {}).get("tenant", {}).get("id", "")
    if tenant != settings.tenant_id:
        raise Refused("tenant not allowed")
    if conversation.get("conversationType") != "personal":
        raise Refused("personal chats only")  # so nobody can click another user's card in a group
    user_id = activity.get("from", {}).get("aadObjectId", "")
    conversation_id, activity_id = conversation.get("id", ""), activity.get("id", "")
    if not GUID.match(user_id) or not isinstance(conversation_id, str) or not 0 < len(conversation_id) <= 512 \
            or not isinstance(activity_id, str) or len(activity_id) > 256:
        raise Refused("invalid ids")
    trace = activity_id or secrets.token_hex(8)
    job = {"user_id": user_id, "session_id": session_key(conversation_id), "trace_id": trace,
           "traceparent": traceparent(trace), "service_url": service_url, "conversation_id": conversation_id,
           "reply_to": activity_id}
    value = activity.get("value")
    if isinstance(value, dict) and value.get("tandem_action"):
        if len(json.dumps(value)) > MAX_VALUE_BYTES:
            raise Refused("card data too large")
        return {**job, "type": "card_action", "data": value, "text": ""}
    text = activity.get("text", "")
    if not isinstance(text, str) or not text.strip() or len(text) > 4000:
        raise Refused("text missing or too long")
    return {**job, "type": "message", "text": text.strip(), "data": {}}


JOB_ID = re.compile(r"^[0-9a-f]{32}$")
WATCH_ID = re.compile(r"^[0-9a-f]{12}$")
TICKET_KEY = re.compile(r"^[A-Z][A-Z0-9_]{1,9}-\d+$")  # same shape as tandem.propose.TICKET_KEY
MAX_DECISION_BYTES = 2048


def build_web_job(user_id: str, body: dict) -> dict:
    """A web chat request as a relay job. The user id comes only from the verified token."""
    conversation_id = f"web-{user_id}"
    trace = secrets.token_hex(8)
    job = {"channel": "web", "job_id": secrets.token_hex(16), "user_id": user_id,
           "session_id": session_key(conversation_id), "trace_id": trace, "traceparent": traceparent(trace),
           "service_url": "", "conversation_id": conversation_id, "reply_to": ""}
    value = body.get("value")
    if isinstance(value, dict) and value.get("tandem_action"):
        if len(json.dumps(value)) > MAX_VALUE_BYTES:
            raise Refused("card data too large")
        return {**job, "type": "card_action", "data": value, "text": ""}
    text = body.get("text", "")
    if not isinstance(text, str) or not text.strip() or len(text) > 4000:
        raise Refused("text missing or too long")
    return {**job, "type": "message", "text": text.strip(), "data": {}}


class BotSecret:
    """The Tandem Bot client secret from Secrets Manager (never logged, cached for the container's life)."""

    def __init__(self, settings: config.Settings, client=None):
        self.settings, self.client, self._value = settings, client, ""

    def __call__(self) -> str:
        if not self._value:
            client = self.client or boto3.client("secretsmanager", region_name=self.settings.region)
            self._value = client.get_secret_value(SecretId=self.settings.bot_secret_arn)["SecretString"]
        return self._value


class Connector:
    """Bot Connector API with a bot token from Entra ID (client credentials)."""

    def __init__(self, settings: config.Settings, http: httpx.Client | None = None, secret=None):
        self.settings = settings
        self.http = http or httpx.Client(timeout=10)
        self.secret = secret or BotSecret(settings)
        self._token, self._expires = "", 0.0

    def _bot_token(self) -> str:
        if time.time() < self._expires - 300:
            return self._token
        url = f"https://login.microsoftonline.com/{self.settings.tenant_id}/oauth2/v2.0/token"
        response = self.http.post(url, data={"grant_type": "client_credentials", "client_id": self.settings.bot_app_id,
                                             "client_secret": self.secret(),
                                             "scope": "https://api.botframework.com/.default"})
        response.raise_for_status()
        body = response.json()
        self._token, self._expires = body["access_token"], time.time() + int(body.get("expires_in", 3600))
        return self._token

    def post(self, service_url: str, conversation_id: str, activity: dict) -> None:
        if not allowed_service_url(service_url, self.settings.allowed_service_hosts):
            raise Refused("serviceUrl host not allowed")
        url = f"{service_url.rstrip('/')}/v3/conversations/{quote(conversation_id, safe='')}/activities"
        response = self.http.post(url, json=activity, headers={"Authorization": f"Bearer {self._bot_token()}"})
        response.raise_for_status()


def reply_activities(result: dict, reply_to: str) -> list[dict]:
    activities = []
    if result.get("text"):
        activities.append({"type": "message", "text": result["text"], "replyToId": reply_to})
    if result.get("cards"):
        activities.append({"type": "message", "attachments": result["cards"][:10], "replyToId": reply_to})
    return activities


class AgentInvoker:
    """Call the agent on AgentCore Runtime. user-jwt (target): HTTPS with the user's Tandem API token,
    which the Runtime JWT authorizer validates. sigv4 (fallback): InvokeAgentRuntime with the user id."""

    def __init__(self, settings: config.Settings, http: httpx.Client | None = None, client=None):
        self.settings, self._http, self._client = settings, http, client

    def __call__(self, payload: dict, user_jwt: str) -> dict:
        s = self.settings
        session = payload.get("session_id") or hashlib.sha256(payload["user_id"].encode()).hexdigest()
        if s.agent_code_version:  # a deploy of new agent code starts new sessions (no stale warm microVM)
            session = f"{session}-{s.agent_code_version}"
        body = json.dumps({k: v for k, v in payload.items() if k != "session_id"}).encode()
        if s.identity_mode == "sigv4":
            client = self._client or boto3.client("bedrock-agentcore", region_name=s.region, config=Config(
                read_timeout=AGENT_TIMEOUT_SECONDS, connect_timeout=5, retries={"max_attempts": 1}))
            response = client.invoke_agent_runtime(agentRuntimeArn=s.agent_runtime_arn, runtimeSessionId=session,
                                                   runtimeUserId=payload["user_id"], contentType="application/json",
                                                   accept="application/json", payload=body)
            return json.loads(response["response"].read())
        http = self._http or httpx.Client(timeout=httpx.Timeout(AGENT_TIMEOUT_SECONDS, connect=5))
        url = (f"https://bedrock-agentcore.{s.region}.amazonaws.com/runtimes/"
               f"{quote(s.agent_runtime_arn, safe='')}/invocations?qualifier=DEFAULT")
        headers = {"Authorization": f"Bearer {user_jwt}", "Content-Type": "application/json",
                   "Accept": "application/json", "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": session}
        if payload.get("traceparent"):
            headers["traceparent"] = payload["traceparent"]
        response = http.post(url, content=body, headers=headers)
        response.raise_for_status()
        return response.json()

    def stop(self, payload: dict, user_jwt: str) -> None:
        """end the user's agent session (the same id __call__ uses), so a model turn in progress stops."""
        s = self.settings
        session = payload.get("session_id") or hashlib.sha256(payload["user_id"].encode()).hexdigest()
        if s.agent_code_version:
            session = f"{session}-{s.agent_code_version}"
        http = self._http or httpx.Client(timeout=httpx.Timeout(15, connect=5))
        url = (f"https://bedrock-agentcore.{s.region}.amazonaws.com/runtimes/"
               f"{quote(s.agent_runtime_arn, safe='')}/stopruntimesession?qualifier=DEFAULT")
        http.post(url, json={}, headers={"Authorization": f"Bearer {user_jwt}", "Content-Type": "application/json",
                                         "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": session})


class EntraSignIn:
    """OpenID Connect sign-in of the browser user with the Tandem Bot app (authorization code + PKCE),
    only to learn their object id before the vault binding is completed."""

    def __init__(self, settings: config.Settings, secret, http: httpx.Client | None = None, keys=None):
        self.settings, self.secret = settings, secret
        self.http = http or httpx.Client(timeout=10)
        base = f"https://login.microsoftonline.com/{settings.tenant_id}"
        self.authorize, self.token_url, self.issuer = f"{base}/oauth2/v2.0/authorize", f"{base}/oauth2/v2.0/token", \
            f"{base}/v2.0"
        self.keys = keys or jwt.PyJWKClient(f"{base}/discovery/v2.0/keys", cache_keys=True, lifespan=3600, timeout=5)

    def url(self, state: str, nonce: str, verifier: str) -> str:
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        return self.authorize + "?" + urlencode({
            "client_id": self.settings.bot_app_id, "response_type": "code", "response_mode": "query",
            "redirect_uri": self.settings.callback_url, "scope": "openid profile", "state": state,
            "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"})

    def user(self, code: str, verifier: str, nonce: str) -> dict:
        response = self.http.post(self.token_url, data={
            "grant_type": "authorization_code", "client_id": self.settings.bot_app_id, "client_secret": self.secret(),
            "code": code, "redirect_uri": self.settings.callback_url, "code_verifier": verifier, "scope": "openid profile"})
        response.raise_for_status()
        id_token = response.json()["id_token"]
        key = self.keys.get_signing_key_from_jwt(id_token)
        claims = jwt.decode(id_token, key.key, algorithms=["RS256"], audience=self.settings.bot_app_id,
                            issuer=self.issuer, leeway=CLOCK_SKEW_SECONDS,
                            options={"require": ["exp", "iss", "aud", "nonce"]})
        if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
            raise Unauthorized("nonce mismatch")
        return claims


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class Relay:
    def __init__(self, settings, keys, connector, start_async, invoke_agent, store: Store, tokens, signer, entra,
                 web_tokens=None, history=None, admin=None, coverage=None, verifier=None):
        self.settings, self.keys, self.connector = settings, keys, connector
        self.start_async, self.invoke_agent = start_async, invoke_agent
        self.store, self.tokens, self.signer, self.entra = store, tokens, signer, entra
        self.web_tokens = web_tokens  # None: the web routes refuse every call (fail closed)
        self.history = history  # tandem.memory.History for the web chat's history after a refresh; None: no history
        # () -> {"no_auto": [...], "disabled": [...]} from the admin table, which the relay can only read
        self.admin = admin or (lambda: {})
        self.coverage = coverage  # tandem.cms.Coverage; made on first use
        self.verifier = verifier  # checks the relay's own signature on stored watches; None: approval pages refuse

    # ---------------- HTTP ----------------
    def handle(self, event: dict, remaining_ms: Callable[[], int] | None = None) -> dict:
        if "tandem_job" in event:  # async self-invocation; only reachable with lambda:InvokeFunction on this function
            return self.run_job(event["tandem_job"], remaining_ms)
        route = (event.get("httpMethod"), event.get("resource") or event.get("path"))
        if route == ("POST", "/api/messages"):
            return self.messages(event)
        if route == ("GET", "/oauth/callback"):
            return self.callback(event.get("queryStringParameters") or {})
        if route == ("GET", "/web"):
            return web.page(self.settings)
        if route == ("GET", "/web/static/{file}"):
            return web.static(str((event.get("pathParameters") or {}).get("file", "")))
        if route == ("POST", "/web/chat"):
            return self.web_chat(event)
        if route == ("GET", "/web/result"):
            return self.web_result(event)
        if route == ("GET", "/web/history"):
            return self.web_history(event)
        if route == ("POST", "/web/new"):
            return self.web_new(event)
        if route == ("GET", "/web/chats"):
            return self.web_chats(event)
        if route == ("POST", "/web/open"):
            return self.web_open(event)
        if route == ("GET", "/web/approval"):
            return self.web_approval(event)
        if route == ("POST", "/web/approval"):
            return self.web_decide(event)
        return _response(404)

    # ---------------- web chat ----------------
    def _web_user(self, event: dict) -> str:
        headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
        if self.web_tokens is None:
            raise web.WebUnauthorized("web sign-in is not configured")
        return self.web_tokens.user(headers.get("authorization", ""))

    def web_chat(self, event: dict) -> dict:
        try:
            user = self._web_user(event)
        except web.WebUnauthorized as err:
            audit.record(action="web_auth", result="unauthorized", error_type=str(err)[:60])
            return _response(401, {"error": "unauthorized"}, web.UNAUTHORIZED_HEADERS)
        raw = event.get("body") or ""
        try:
            body = json.loads(base64.b64decode(raw) if event.get("isBase64Encoded") else raw)
            if len(raw) > MAX_BODY_BYTES or not isinstance(body, dict):
                raise ValueError("body")
            job = build_web_job(user, body)
        except (ValueError, TypeError, Refused):
            return _response(400, {"error": "bad request"})
        self.store.put_web_result(user, job["job_id"], [], done=False)
        # Names the conversation for Earlier chats from its first real message: the page sends "help" itself.
        if job.get("type") == "message" and job.get("text") and not NOT_A_TITLE.match(job["text"]):
            self.store.name_chat(user, self.store.web_profile(user)["policy_session"], job["text"])
        audit.record(user_id=user, action=f"web_{job['type']}", trace_id=job["trace_id"], result="accepted")
        try:
            self.start_async(job)
        except (BotoCoreError, ClientError) as err:
            audit.record(user_id=user, action="web_dispatch", trace_id=job["trace_id"], result="error",
                         error_type=type(err).__name__)
            return _response(500, {"error": "dispatch failed"})
        return _response(202, {"job": job["job_id"]})

    def web_result(self, event: dict) -> dict:
        try:
            user = self._web_user(event)
        except web.WebUnauthorized:
            return _response(401, {"error": "unauthorized"}, web.UNAUTHORIZED_HEADERS)
        job_id = str((event.get("queryStringParameters") or {}).get("job", ""))
        if not JOB_ID.match(job_id):
            return _response(400, {"error": "bad job id"})
        item = self.store.get_web_result(user, job_id)  # keyed by the caller: nobody reads another user's answers
        if item is None:
            return _response(404, {"error": "not found"})
        return _response(200, {"done": bool(item.get("done")), "activities": item.get("activities", [])})

    def _web_caller(self, event: dict) -> tuple[str, dict | None]:
        """(user id, None), or ("", the 401 response) for anything but a valid employee token."""
        try:
            return self._web_user(event), None
        except web.WebUnauthorized as err:
            audit.record(action="web_auth", result="unauthorized", error_type=str(err)[:60])
            return "", _response(401, {"error": "unauthorized"}, web.UNAUTHORIZED_HEADERS)

    def web_history(self, event: dict) -> dict:
        """The current web conversation after a refresh: user and Tandem text only, for the caller only."""
        user, refused = self._web_caller(event)
        if refused:
            return refused
        try:  # notices that arrived while the page was closed
            alerts = self.store.take_alerts(user)
        except Exception as err:
            audit.record(user_id=user, action="cms_inbox", result="error", error_type=type(err).__name__)
            alerts = []
        if self.history is None:
            return _response(200, {"turns": [], "alerts": alerts})
        session = memory.history_session(user, self.store.web_profile(user)["policy_session"])
        try:
            turns = self.history.recent(user, session, memory.SHOW_MESSAGES)  # keyed by the verified token's oid
        except Exception as err:  # the chat still works; the page starts empty
            audit.record(user_id=user, action="web_history", result="error", error_type=type(err).__name__)
            return _response(200, {"turns": [], "unavailable": True, "alerts": alerts})
        return _response(200, {"turns": [{"role": t["role"], "text": t["text"]} for t in turns], "alerts": alerts})

    def web_chats(self, event: dict) -> dict:
        """the caller's own earlier conversations, newest first."""
        user, refused = self._web_caller(event)
        if refused:
            return refused
        return _response(200, {"chats": self.store.list_chats(user),
                               "current": self.store.web_profile(user)["policy_session"]})

    def web_open(self, event: dict) -> dict:
        user, refused = self._web_caller(event)
        if refused:
            return refused
        try:
            session = str(json.loads(event.get("body") or "{}").get("session", ""))
        except ValueError:
            session = ""
        if not re.match(r"^conv-[0-9a-f]{32}$", session) or not self.store.open_chat(user, session):
            return _response(404, {"error": "not found"})
        audit.record(user_id=user, action="web_open_chat", result="ok")
        return _response(200, {"ok": True})

    def web_new(self, event: dict) -> dict:
        """'New chat': a new conversation, so nothing from the old one goes back into the model."""
        user, refused = self._web_caller(event)
        if refused:
            return refused
        self.store.new_web_conversation(user)
        audit.record(user_id=user, action="web_new_chat", result="ok")
        return _response(200, {"ok": True})

    # ---------------- Jira approval page ----------------
    def _approval(self, event: dict, params: dict) -> tuple[dict | None, dict | None]:
        """(the signed-in approver and the watch they may decide, None), or (None, the error response).
        Every mismatch gets the same 404, so the link tells nobody but the approver anything about the ticket."""
        approver, refused = self._web_caller(event)
        if refused:
            return None, refused
        requester = str(params.get("from", ""))
        ticket, watch_id = str(params.get("ticket", "")), str(params.get("approve", ""))
        if not GUID.match(requester) or not TICKET_KEY.match(ticket) or not WATCH_ID.match(watch_id):
            return None, _response(400, {"error": "bad request"})
        item, record = self.store.get_watch(requester, ticket), None
        if item is not None and self.verifier is not None and item.get("watch_id") == watch_id:
            try:
                record = self.verifier.verify(item["signed"], "watch")  # the agent role writes watches: re-check
            except signing.InvalidSignature:
                record = None
            except (BotoCoreError, ClientError) as err:  # KMS unavailable: nothing is shown or decided
                audit.record(action="approval_page", target_id=ticket, result="error", error_type=type(err).__name__)
                return None, _response(503, {"error": "unavailable"})
        if record is None or record["user"] != requester or record["ticket_key"] != ticket \
                or record["watch_id"] != watch_id or record["approver_oid"] != approver or approver == requester:
            audit.record(user_id=requester if GUID.match(requester) else "", action="approval_page",
                         target_id=ticket, result="refused", approver=approver)
            return None, _response(404, {"error": "not found"})
        return {"approver": approver, "requester": requester, "ticket": ticket, "watch_id": watch_id, "item": item,
                "record": record}, None

    def web_approval(self, event: dict) -> dict:
        """What the approver is asked to decide, for the approver named in the signed watch only."""
        found, refused = self._approval(event, event.get("queryStringParameters") or {})
        if refused:
            return refused
        record, s = found["record"], self.settings
        names = {"approve": s.jira_approved_status, "reject": s.jira_rejected_status}
        return _response(200, {"ticket": found["ticket"], "from_status": record["from_status"],
                               "status": found["item"]["status"], "expires": record["exp"],
                               "outcomes": [{"outcome": o, "to": names[o]} for o in ("approve", "reject")
                                            if record["transitions"].get(o)]})

    def web_decide(self, event: dict) -> dict:
        """The approver's decision: checked here, signed with the relay key, then run for the requester (async)."""
        raw = event.get("body") or ""
        try:
            body = json.loads(raw)
            if len(raw) > MAX_DECISION_BYTES or not isinstance(body, dict):
                raise ValueError("body")
        except (ValueError, TypeError):
            return _response(400, {"error": "bad request"})
        found, refused = self._approval(event, body)
        if refused:
            return refused
        outcome, record = str(body.get("outcome", "")), found["record"]
        requester, ticket, approver = found["requester"], found["ticket"], found["approver"]
        if outcome not in ("approve", "reject") or not record["transitions"].get(outcome):
            return _response(400, {"error": "bad request"})
        if found["item"]["status"] != "active":
            return _response(409, {"error": "decided", "message": "This request was already decided or has closed."})
        if "jira_ticket" in self._admin().get("disabled", []):
            audit.record(user_id=requester, action="approval_decision", target_id=ticket, result="admin_disabled",
                         approver=approver)
            return _response(403, {"error": "disabled",
                                   "message": "Jira actions are turned off by your admin, so the ticket is unchanged."})
        trace = secrets.token_hex(8)
        try:
            self.tokens.get(requester)  # here, so the approver learns now if the requester has to sign in again
            decision = self.signer.sign(signing.watch_decision(requester, found["watch_id"], ticket, outcome, approver))
        except SignInRequired:
            self._tell(requester, f"{record['approver_address']} wants to decide on {ticket}, but your Tandem sign-in "
                                  "has expired. Say hi to me to sign in, then ask them to open the link again.")
            return _response(409, {"error": "sign_in", "message": "The person who asked for this approval has to sign "
                                                                  "in to Tandem again. Please try again later."})
        except (BotoCoreError, ClientError) as err:  # vault or KMS unavailable: nothing is decided
            audit.record(user_id=requester, action="approval_decision", trace_id=trace, result="error",
                         error_type=type(err).__name__)
            return _response(503, {"error": "unavailable", "message": "Tandem couldn't record that just now. "
                                                                       "Please try again."})
        job = {"type": "watch_decision", "user_id": requester, "trace_id": trace, "traceparent": traceparent(trace),
               "data": {"watch": found["item"]["signed"], "decision": decision}}
        audit.record(user_id=requester, action="approval_decision", trace_id=trace, target_id=ticket, decision=outcome,
                     result="signed", approver=approver)
        try:
            self.start_async(job)
        except (BotoCoreError, ClientError) as err:
            audit.record(user_id=requester, action="approval_dispatch", trace_id=trace, result="error",
                         error_type=type(err).__name__)
            return _response(500, {"error": "dispatch failed"})
        return _response(202, {"ok": True, "message": "Thanks. Your decision was sent, and the requester is told "
                                                       "when the ticket moves."})

    def _watch_decision(self, job: dict) -> dict:
        """Run an approver's signed decision for the requester: the async half of POST /web/approval."""
        user, data = job["user_id"], job.get("data") or {}
        ticket = str(((data.get("watch") or {}).get("record") or {}).get("ticket_key", ""))[:32]
        with audit.audited(user, "approval_decision_run", job.get("trace_id", ""), target_id=ticket) as event:
            if "jira_ticket" in self._admin().get("disabled", []):  # switched off since the click
                event["result"] = "admin_disabled"
                self._tell(user, f"The approver decided on {ticket}, but Jira actions are turned off by your admin, "
                                 "so the ticket is unchanged.")
                return {"status": "refused"}
            try:
                token = self.tokens.get(user)
            except SignInRequired:
                event["result"] = "sign_in"
                self._tell(user, f"I couldn't act on the approver's decision for {ticket}: your Tandem sign-in has "
                                 "expired. Say hi to me to sign in, then ask them to open the link again.")
                return {"status": "sign_in"}
            base = {"user_id": user, "trace_id": job.get("trace_id", ""), "traceparent": job.get("traceparent", ""),
                    "conversation_id": ""}
            try:
                result = self.invoke_agent({**base, "type": "decide", "data": data}, token)
            except Exception as err:  # boundary: the requester hears about it; the watch is still active
                event["result"], event["error_type"] = "error", _error_detail(err)
                self._tell(user, f"I couldn't act on the approver's decision for {ticket} just now. Ask them to open "
                                 "the link again.")
                return {"status": "error"}
            event["result"] = str(result.get("status", "unknown"))[:20]
            if result.get("text"):
                self._tell(user, result["text"])
        return {"status": "done"}

    def _tell(self, user_id: str, message: str) -> None:
        """A notice for a user: in Teams when they have a Teams conversation, else kept for the web chat."""
        card = cards.result_card(message)
        profile = self.store.get_profile(user_id)
        if profile:
            try:
                self.connector.post(profile["service_url"], profile["conversation_id"],
                                    {"type": "message", "attachments": [card]})
                return
            except Exception as err:  # Teams unreachable: keep it for the web chat instead of losing it
                audit.record(user_id=user_id, action="notice_post", result="error", error_type=type(err).__name__)
        self.store.put_alert(user_id, card)

    def messages(self, event: dict) -> dict:
        headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
        raw = event.get("body") or ""
        try:
            body = base64.b64decode(raw) if event.get("isBase64Encoded") else raw.encode()
            if len(body) > MAX_BODY_BYTES:
                return _response(413)
            activity = json.loads(body)
            if not isinstance(activity, dict):
                raise ValueError("activity must be an object")
        except (ValueError, TypeError):
            return _response(401)  # unauthenticated garbage gets the same answer as a bad token
        try:
            verify_token(headers.get("authorization", ""), activity, self.settings.bot_app_id, self.keys)
            job = build_job(activity, self.settings)
        except Unauthorized as err:
            audit.record(action="relay_auth", result="unauthorized", error_type=str(err)[:60])
            return _response(401)
        except Refused as err:
            audit.record(action="relay_validate", result="refused", error_type=str(err)[:60])
            return _response(403)
        if job is None:
            return _response(200)
        audit.record(user_id=job["user_id"], action=f"relay_{job['type']}", trace_id=job["trace_id"],
                     target_id=str(job.get("data", {}).get("action_id", ""))[:64], result="accepted")
        try:
            self.connector.post(job["service_url"], job["conversation_id"], {"type": "typing"})
        except Exception as err:  # typing is best effort, but never silent
            audit.record(user_id=job["user_id"], action="relay_typing", trace_id=job["trace_id"], result="error",
                         error_type=type(err).__name__)
        try:
            self.start_async(job)
        except (BotoCoreError, ClientError) as err:
            audit.record(user_id=job["user_id"], action="relay_dispatch", trace_id=job["trace_id"], result="error",
                         error_type=type(err).__name__)
            return _response(500)
        return _response(200)

    # ---------------- async half ----------------
    def run_job(self, job: dict, remaining_ms: Callable[[], int] | None = None) -> dict:
        if job.get("type") == "watch_decision":  # a Jira approver's decision from the approval page
            return self._watch_decision(job)
        web_job = job.get("channel") == "web"
        if not web_job and not allowed_service_url(job.get("service_url", ""), self.settings.allowed_service_hosts):
            return {"status": "refused"}
        lock, delivered = threading.Lock(), []

        def deliver(result: dict) -> bool:
            """Exactly one of the answer or the timeout card reaches the user."""
            with lock:
                if delivered:
                    return False
                delivered.append(True)
            self._deliver(job, result)
            return True

        def timed_out() -> None:
            if deliver({"cards": [cards.failure_card("your request (it took too long)", _retry_data(job))]}):
                audit.record(user_id=job["user_id"], action="relay_job", trace_id=job["trace_id"], result="timeout")
        timer = None
        if remaining_ms is not None:
            timer = threading.Timer(max(remaining_ms() / 1000 - DEADLINE_MARGIN_SECONDS, 0), timed_out)
            timer.daemon = True
            timer.start()
        try:
            with audit.audited(job["user_id"], "relay_job", job["trace_id"]) as event:
                try:
                    result = self._job(job)
                except Exception as err:  # AgentCore or Gateway errors become a failure card with Retry
                    event["result"], event["error_type"] = "error", _error_detail(err)
                    result = {"cards": [cards.failure_card("your request", _retry_data(job))]}
                if not deliver(result):
                    event["result"] = "late"  # the timeout card was already shown
        finally:
            if timer is not None:
                timer.cancel()
        return {"status": "done"}

    def _deliver(self, job: dict, result: dict) -> None:
        activities = reply_activities(result, job.get("reply_to", ""))
        if job.get("channel") == "web":  # the browser polls; a sign-in card keeps the job open until the replay answers
            self.store.put_web_result(job["user_id"], job["job_id"], activities,
                                      done=not result.get("awaiting_sign_in"))
            return
        for activity in activities:  # one failed post must not stop the rest, and is never silent
            try:
                self.connector.post(job["service_url"], job["conversation_id"], activity)
            except Exception as err:
                audit.record(user_id=job["user_id"], action="relay_post", trace_id=job["trace_id"], result="error",
                             error_type=type(err).__name__)

    def _job(self, job: dict) -> dict:
        result = self._answer(job)
        if job.get("channel") == "web":  # the web chat has no push, so notices ride on the next reply
            try:
                notices = self.store.take_alerts(job["user_id"])
            except Exception as err:  # the answer still goes out; the notices stay for the next reply
                audit.record(user_id=job["user_id"], action="cms_inbox", trace_id=job["trace_id"], result="error",
                             error_type=type(err).__name__)
                notices = []
            if notices:
                result = {**result, "cards": [*notices, *result.get("cards", [])]}
        return result

    def _answer(self, job: dict) -> dict:
        user, data = job["user_id"], job.get("data", {})
        profile = (self.store.web_profile(user) if job.get("channel") == "web"
                   else self.store.put_profile(user, job["service_url"], job["conversation_id"]))
        job = {**job, "memory_session": profile["policy_session"]}  # the click's outcome goes into this conversation
        action = data.get("tandem_action")
        if action == "cancel_all" or (not data and job.get("text", "").strip().lower().rstrip(".!") in CANCEL_WORDS):
            return self._cancel(job)
        if action == "remove_rule":
            return self._remove_rule(job, str(data.get("rule", "")))
        if action == "save_settings":
            return self._save_settings(job, data)
        if action == "start" and data.get("choice") == "settings":
            return {"cards": [cards.settings_card(self.store.get_settings(user), self._admin())]}
        if action == "start" and data.get("choice") == "cms_alerts":
            return {"cards": [cards.cms_rules_card(self.store.list_cms_rules(user))]}
        if action in CMS_CLICKS:
            return self._cms_click(job, action, str(data.get("doc", "")))
        command = None if data else cms.parse(job.get("text", ""))
        if command:  # alert rules are made in code from the user's words, never by the model
            return self._cms_command(job, *command)
        try:
            token = self.tokens.get(user)
        except SignInRequired as need:
            self.store.put_auth(need.session_uri, user, self.settings.tandem_api_provider, job)
            audit.record(user_id=user, action="sign_in_card", trace_id=job["trace_id"], result="sent")
            return {"cards": [cards.sign_in_card(need.url)], "awaiting_sign_in": True}
        if action == "decide":
            return self._click(job, data, token)
        base = {k: job.get(k, "") for k in ("user_id", "trace_id", "traceparent", "conversation_id", "session_id")}
        result = self.invoke_agent({**base, "type": "message", "text": job.get("text", ""), "data": data,
                                    "policy_session": profile["policy_session"]}, token)
        return self._run_allowed(job, result, token)

    def _sign(self, pending: dict, tool: str, decision: str) -> dict:
        args = {k: v for k, v in pending["payload"].items() if not k.startswith("_")}
        record = signing.approval(pending["user_id"], pending["action_id"], tool, decision, pending["payload_hash"],
                                  gateway.approval_fields(tool, args))
        return self.signer.sign(record)

    def _decide(self, job: dict, pending: dict, tool: str, decision: str, token: str) -> dict:
        data = {"approval": self._sign(pending, tool, decision)}
        if pending["action"] == "email_approval":
            w = pending["payload"]["_watch"]
            data["watch"] = self.signer.sign(signing.watch(
                pending["user_id"], w["watch_id"], w["ticket_key"], w["cloud_id"], w["transitions"], w["from_status"],
                w["approver_oid"], w["approver_address"]))
        audit.record(user_id=job["user_id"], action=tool, trace_id=job["trace_id"], target_id=pending["action_id"],
                     decision=decision, result="signed")
        base = {k: job.get(k, "") for k in ("user_id", "trace_id", "traceparent", "conversation_id", "session_id")}
        extra = {"memory_session": job["memory_session"]} if job.get("memory_session") else {}
        return self.invoke_agent({**base, "type": "decide", "data": data, **extra}, token)

    def _click(self, job: dict, data: dict, token: str) -> dict:
        """owner, status, expiry and button checked here, then signed."""
        user, button = job["user_id"], str(data.get("decision", ""))
        pending = self.store.get_pending(user, str(data.get("action_id", ""))[:64])  # keyed by the clicker: owner check
        if pending is None or pending["status"] != "pending" or pending["expires_at"] <= int(self.store.clock()):
            return {"text": "That request is no longer available. Ask me again if you still need it."}
        if button in ("discard", "reject", "cancel"):
            status = "cancelled" if button == "cancel" else "rejected"
            self.store.set_pending_status(user, pending["action_id"], status, expect="pending")
            audit.record(user_id=user, action=pending["action"], trace_id=job["trace_id"],
                         target_id=pending["action_id"], decision=button, result=status)
            return {"text": ("Cancelled." if button == "cancel" else "OK, discarded.") + " Nothing was sent or changed."}
        if gateway.CATEGORY.get(pending["action"]) in self._admin().get("disabled", []):  # incl. the approval email
            audit.record(user_id=user, action=pending["action"], trace_id=job["trace_id"],
                         target_id=pending["action_id"], decision=button, result="admin_disabled")
            return {"text": "Your admin has turned this action off, so I can't do it. Nothing was sent or changed."}
        chosen = gateway.click_tool(pending, button)
        if chosen is None:
            return {"text": "I didn't recognise that choice."}
        edited = data.get("body")
        if pending["action"] == "reply" and isinstance(edited, str) and edited.strip() \
                and edited[:MAX_EDIT_CHARS] != pending["payload"]["comment"]:
            pending = self.store.update_pending_payload(
                user, pending["action_id"], {**pending["payload"], "comment": edited[:MAX_EDIT_CHARS]})
        return self._decide(job, pending, *chosen, token)

    def _run_allowed(self, job: dict, result: dict, token: str) -> dict:
        """an action the user set to Allowed runs with decision auto and no card."""
        drop, extra = set(), []
        for item in result.get("pending", []):
            pending = self.store.get_pending(job["user_id"], str(item.get("action_id", "")))
            setting = gateway.SETTING.get(pending["action"]) if pending else None
            tool = gateway.auto_tool(pending) if setting else None
            # A preview (target not connected) always shows its card: running it would only report 'not connected'.
            locked = set(self._admin().get("no_auto", [])) | set(self._admin().get("disabled", []))
            if tool and not pending.get("preview") and setting not in locked \
                    and self.store.is_allowed(job["user_id"], setting):
                decided = self._decide(job, pending, tool, "auto", token)
                drop.add(item.get("card_index"))
                extra.extend(decided.get("cards", []))
        kept = [c for i, c in enumerate(result.get("cards", [])) if i not in drop]
        return {"text": result.get("text", ""), "cards": kept + extra}

    def _admin(self) -> dict:
        try:
            found = self.admin() or {}
        except Exception as err:  # fail safe: no automatic actions when the admin settings can't be read
            audit.record(action="admin_settings", result="error", error_type=type(err).__name__)
            return {"no_auto": list(WRITE_CATEGORIES), "disabled": []}
        return {"no_auto": [a for a in found.get("no_auto", []) if a in WRITE_CATEGORIES],
                "disabled": [a for a in found.get("disabled", []) if a in WRITE_CATEGORIES]}

    def _cancel(self, job: dict) -> dict:
        """cancel open approvals (pending only, one conditional update each, so a click racing the cancel
        can't both win), stop the agent session, and report what had already started."""
        user, cancelled, running = job["user_id"], [], []
        for item in self.store.open_pending(user):
            what = cards.ACTION_LABELS.get(gateway.SETTING.get(item["action"], ""), item["action"])
            if item["status"] == "pending" and self.store.set_pending_status(user, item["action_id"], "cancelled",
                                                                             expect="pending"):
                cancelled.append(f"{item['action']} ({what.lower()})" if what != item["action"] else item["action"])
            else:
                running.append(item["action"])
        try:
            self.invoker_stop(job)
        except Exception as err:  # the approvals are already cancelled; a session that won't stop times out itself
            audit.record(user_id=user, action="stop_session", trace_id=job["trace_id"], result="error",
                         error_type=type(err).__name__)
        audit.record(user_id=user, action="cancel", trace_id=job["trace_id"], result="cancelled",
                     decision=f"{len(cancelled)} cancelled, {len(running)} running")
        return {"cards": [cards.cancelled_card(cancelled, running)]}

    def invoker_stop(self, job: dict) -> None:
        stop = getattr(self.invoke_agent, "stop", None)
        if stop is not None:
            stop({k: job.get(k, "") for k in ("user_id", "session_id")}, self.tokens.get(job["user_id"]))

    # ---------------- CMS document alerts ----------------
    def _cms_command(self, job: dict, verb: str, doc: tuple[str, str] | None) -> dict:
        user = job["user_id"]
        if verb == "list":
            return {"cards": [cards.cms_rules_card(self.store.list_cms_rules(user))]}
        kind, display_id = doc
        if verb == "remove":
            return self._cms_click(job, "cms_remove", display_id)
        rules = self.store.list_cms_rules(user)
        if display_id not in {r["display_id"] for r in rules} and len(rules) >= cms.MAX_RULES:
            return {"text": f"You already have {cms.MAX_RULES} Document alerts. Remove one first.",
                    "cards": [cards.cms_rules_card(rules)]}
        try:
            self.coverage = self.coverage or cms.Coverage()
            current = self.coverage.lookup(kind, display_id)
        except Exception as err:  # CMS unreachable or changed shape: say so; nothing is saved
            audit.record(user_id=user, action="cms_rule", trace_id=job["trace_id"], target_id=display_id,
                         result="error", error_type=type(err).__name__)
            return {"text": "I couldn't reach the CMS Coverage API just now, so the alert isn't set. Please try again "
                            "in a few minutes."}
        if current is None:
            audit.record(user_id=user, action="cms_rule", trace_id=job["trace_id"], target_id=display_id,
                         result="refused")
            return {"text": f"I couldn't find {kind} {display_id} in the current CMS list, so the alert isn't set. "
                            "Check the id (LCDs start with L, articles with A; NCDs look like 100.3)."}
        self.store.put_cms_rule(user, current)
        audit.record(user_id=user, action="cms_rule", trace_id=job["trace_id"], target_id=display_id, result="ok")
        note = (f"Alert set for {kind} {display_id}, version {current['version']}, last updated "
                f"{cms.when(current['updated'])}. I check CMS every hour and tell you here when it changes.")
        return {"cards": [cards.cms_rules_card(self.store.list_cms_rules(user), note)]}

    def _cms_click(self, job: dict, action: str, display_id: str) -> dict:
        user = job["user_id"]
        if not CMS_DOC.match(display_id):
            return {"text": "I didn't recognise that alert."}
        if action == "cms_remove":
            done = self.store.delete_cms_rule(user, display_id)
            note = f"Alert removed for {display_id}." if done else f"There was no alert for {display_id}."
        else:
            done = self.store.set_cms_rule_status(user, display_id, "paused" if action == "cms_pause" else "active")
            note = (f"Alert {'paused' if action == 'cms_pause' else 'resumed'} for {display_id}." if done
                    else f"That alert for {display_id} was already {'paused' if action == 'cms_pause' else 'on'}"
                         " or no longer exists.")
        audit.record(user_id=user, action=action, trace_id=job["trace_id"], target_id=display_id,
                     result="ok" if done else "refused")
        return {"cards": [cards.cms_rules_card(self.store.list_cms_rules(user), note)]}

    def _remove_rule(self, job: dict, rule: str) -> dict:
        """removing a rule sets that action back to Ask first; only this card click can do it."""
        if rule in WRITE_ACTIONS:
            self.store.set_setting(job["user_id"], rule, ASK)
            audit.record(user_id=job["user_id"], action="remove_rule", trace_id=job["trace_id"], decision=rule,
                         result="ok")
        return {"text": "Rule removed: that action asks you first again.",
                "cards": [cards.settings_card(self.store.get_settings(job["user_id"]), self._admin())]}

    def _save_settings(self, job: dict, inputs: dict) -> dict:
        """only this card click changes settings; nothing the model says can."""
        changed = []
        locked = set(self._admin().get("no_auto", [])) | set(self._admin().get("disabled", []))
        for action in WRITE_ACTIONS:
            if f"setting_{action}" in inputs and action not in locked:
                value = ALLOWED if str(inputs[f"setting_{action}"]).lower() == "true" else ASK
                self.store.set_setting(job["user_id"], action, value)
                changed.append(f"{action}={value}")
        audit.record(user_id=job["user_id"], action="save_settings", trace_id=job["trace_id"],
                     decision=",".join(changed), result="ok")
        return {"text": "Settings saved. They apply from your next request.",
                "cards": [cards.settings_card(self.store.get_settings(job["user_id"]), self._admin())]}

    # ---------------- OAuth callback ----------------
    def callback(self, query: dict) -> dict:
        try:
            if "state" in query:
                return self._callback_return(query)
            session = str(query.get("session_id", ""))
            if not 0 < len(session) <= 2048:
                return _page(400, "This sign-in link is not valid.")
            if self.store.get_auth(session) is None:
                return _page(403, "This sign-in link has expired or is not valid. Ask Tandem again in Teams.")
            state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(16), secrets.token_urlsafe(48)
            self.store.update_auth(session, {"state_hash": _hash(state), "nonce": nonce, "pkce": verifier})
            packed = base64.urlsafe_b64encode(session.encode()).decode().rstrip("=") + "." + state
            return _page(302, "Checking your sign-in...", self.entra.url(packed, nonce, verifier))
        except Exception as err:  # boundary: fail closed, never attach a token on error
            audit.record(action="oauth_callback", result="error", error_type=type(err).__name__)
            return _page(403, "Sign-in could not be completed. Ask Tandem again in Teams.")

    def _callback_return(self, query: dict) -> dict:
        packed, _, state = str(query.get("state", "")).partition(".")
        try:
            session = base64.urlsafe_b64decode(packed + "=" * (-len(packed) % 4)).decode()
        except ValueError:
            return _page(400, "This sign-in link is not valid.")
        auth = self.store.get_auth(session)
        if auth is None or not auth.get("state_hash") or not hmac.compare_digest(auth["state_hash"], _hash(state)):
            return _page(403, "This sign-in link has expired or is not valid. Ask Tandem again in Teams.")
        if "code" not in query:  # Entra returned an error (for example access_denied); its code is not secret
            audit.record(user_id=auth["user_id"], action="oauth_callback", result="error",
                         error_type=str(query.get("error", "no_code"))[:64])
            return _page(403, "Please sign in to Microsoft 365 in this browser, then use the Teams sign-in card again.")
        claims = self.entra.user(str(query["code"]), auth["pkce"], auth["nonce"])
        if claims.get("oid") != auth["user_id"] or claims.get("tid") != self.settings.tenant_id:
            self.store.delete_auth(session)
            audit.record(user_id=auth["user_id"], action="oauth_callback", result="refused_other_user")
            return _page(403, "This sign-in was started by a different Teams user, so it was not completed.")
        self.tokens.complete(session, auth["user_id"])
        self.store.delete_auth(session)
        audit.record(user_id=auth["user_id"], action="oauth_callback", result="completed")
        self.start_async(auth["request"])  # continue the original request
        return _page(200, "You're signed in. You can close this tab and go back to Teams.")


def _error_detail(err: Exception) -> str:
    """Error type, plus the HTTP status and AgentCore's error text for a failed Runtime call (no user data in it)."""
    response = getattr(err, "response", None)
    if isinstance(err, httpx.HTTPStatusError) and response is not None:
        return f"{type(err).__name__} {response.status_code} {response.text[:160]}"
    return type(err).__name__


def _retry_data(job: dict) -> dict:
    if job["type"] == "card_action":
        return job.get("data", {})
    return {"tandem_action": "ask", "text": job.get("text", "")}


# The async half answers before Lambda's timeout kills it: a timeout would otherwise lose the reply silently.
DEADLINE_MARGIN_SECONDS = 15
_relay: Relay | None = None


def _build(context) -> Relay:
    from tandem.tokens import TandemTokens
    settings = config.load(required=REQUIRED)
    cards.configure(settings.support_url)
    function_arn = context.invoked_function_arn
    lambda_client = boto3.client("lambda", region_name=settings.region)

    def start_async(job: dict) -> None:
        lambda_client.invoke(FunctionName=function_arn, InvocationType="Event",
                             Payload=json.dumps({"tandem_job": job}).encode())

    table = boto3.resource("dynamodb", region_name=settings.region).Table(settings.table_name)
    secret = BotSecret(settings)
    return Relay(settings, BotFrameworkKeys(), Connector(settings, secret=secret), start_async, AgentInvoker(settings),
                 Store(table), TandemTokens(boto3.client("bedrock-agentcore", region_name=settings.region), settings),
                 signing.Signer(boto3.client("kms", region_name=settings.region), settings.signing_key_id),
                 EntraSignIn(settings, secret), web.EntraAccessTokens(settings),
                 memory.History(boto3.client("bedrock-agentcore", region_name=settings.region), settings.memory_id)
                 if settings.memory_id else None, admin_settings(settings),
                 verifier=signing.Verifier(boto3.client("kms", region_name=settings.region), settings.signing_key_id))


def admin_settings(settings) -> Callable[[], dict]:
    """the admin item, read on every action so a change applies to the next one (no cache, one GetItem)."""
    if not settings.admin_table:
        return lambda: {}
    admin = boto3.resource("dynamodb", region_name=settings.region).Table(settings.admin_table)
    return lambda: admin.get_item(Key={"pk": "ADMIN"}).get("Item") or {}


def handler(event, context):
    global _relay
    if _relay is None:
        try:
            _relay = _build(context)
        except config.ConfigError as err:
            audit.record(action="relay_config", result="error", error_type=str(err))
            return _response(500)
    return _relay.handle(event, getattr(context, "get_remaining_time_in_millis", None))
