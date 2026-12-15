# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import time
import types
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from bot.relay import EntraSignIn, Relay
from tandem import config
from tandem.state import Store
from tests.fakes import ALICE, BOB, TENANT, FakeConnector, FakeTable, FakeTokens

BOT_ID = "11111111-2222-3333-4444-555555555555"
ENTRA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SETTINGS = config.load(env={"TANDEM_TABLE_NAME": "tandem-state", "TANDEM_BOT_APP_ID": BOT_ID, "TANDEM_TENANT_ID": TENANT,
                            "TANDEM_CALLBACK_URL": "https://api.test/prod/oauth/callback"})
SESSION = "urn:ietf:params:oauth:request_uri:session-1"


class EntraHttp:
    """Entra's token endpoint: returns an id token for `oid` carrying the nonce it is told."""

    def __init__(self):
        self.oid, self.nonce, self.posts = ALICE, "", []

    def post(self, url, data):
        self.posts.append((url, data))
        claims = {"oid": self.oid, "tid": TENANT, "aud": BOT_ID, "nonce": self.nonce, "exp": int(time.time()) + 300,
                  "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0"}
        body = {"id_token": jwt.encode(claims, ENTRA_KEY, algorithm="RS256")}
        return types.SimpleNamespace(raise_for_status=lambda: None, json=lambda: body)


@pytest.fixture
def world():
    store, http, started = Store(FakeTable()), EntraHttp(), []
    keys = types.SimpleNamespace(get_signing_key_from_jwt=lambda t: types.SimpleNamespace(key=ENTRA_KEY.public_key()))
    entra = EntraSignIn(SETTINGS, secret=lambda: "test-only", http=http, keys=keys)
    relay = Relay(SETTINGS, None, FakeConnector(), started.append, None, store, FakeTokens(), None, entra)
    store.put_auth(SESSION, ALICE, "tandem-microsoft", {"type": "message", "user_id": ALICE, "text": "Reply to Dana"})
    return {"relay": relay, "store": store, "http": http, "started": started}


def callback(relay, **query):
    return relay.handle({"resource": "/oauth/callback", "httpMethod": "GET", "queryStringParameters": query})


def sign_in(world, oid):
    first = callback(world["relay"], session_id=SESSION)
    assert first["statusCode"] == 302
    location = urlparse(first["headers"]["Location"])
    params = {k: v[0] for k, v in parse_qs(location.query).items()}
    assert location.hostname == "login.microsoftonline.com" and "prompt" not in params  # interactive when there is no session
    assert params["scope"] == "openid profile"  # without profile, Entra v2 ID tokens carry no oid or tid
    assert params["code_challenge_method"] == "S256" and params["redirect_uri"] == SETTINGS.callback_url
    world["http"].oid, world["http"].nonce = oid, params["nonce"]
    return callback(world["relay"], state=params["state"], code="auth-code")


def test_callback_for_the_same_user_completes_and_continues_the_request(world):
    result = sign_in(world, ALICE)
    assert result["statusCode"] == 200
    assert world["relay"].tokens.completed == [(SESSION, ALICE)]
    assert world["started"] == [{"type": "message", "user_id": ALICE, "text": "Reply to Dana"}]
    assert world["store"].get_auth(SESSION) is None  # the binding is used once
    assert "code_verifier" in world["http"].posts[0][1]


def test_callback_opened_by_a_different_user_is_refused(world):
    result = sign_in(world, BOB)
    assert result["statusCode"] == 403
    assert world["relay"].tokens.completed == [] and world["started"] == []


def test_unknown_session_or_forged_state_is_refused(world):
    assert callback(world["relay"], session_id="urn:other")["statusCode"] == 403
    callback(world["relay"], session_id=SESSION)
    assert callback(world["relay"], state="dXJuOm90aGVy.forged", code="c")["statusCode"] == 403
    assert callback(world["relay"])["statusCode"] == 400
    assert world["relay"].tokens.completed == []
