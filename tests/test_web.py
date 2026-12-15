# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Web chat: fail-closed Entra token check, per-user results, the sign-in replay, and no effect on Teams."""
import json
import time
import types

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from bot import web
from bot.relay import Relay
from tandem import config, memory, signing
from tandem.state import Store
from tests.fakes import ALICE, BOB, TENANT, FakeConnector, FakeKms, FakeMemory, FakeTable, FakeTokens, user_jwt

CLIENT = "5eed0000-0000-4000-8000-00000000c0c0"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SETTINGS = config.load(env={
    "TANDEM_TABLE_NAME": "tandem-state-vpc", "TANDEM_BOT_APP_ID": "11111111-2222-3333-4444-555555555555",
    "TANDEM_TENANT_ID": TENANT, "TANDEM_ALLOWED_SERVICE_HOSTS": "smba.trafficmanager.net",
    "TANDEM_SIGNING_KEY_ID": "alias/tandem-approvals-vpc", "TANDEM_CALLBACK_URL": "https://api.test/prod/oauth/callback",
    "TANDEM_API_AUDIENCE": f"api://{CLIENT}"})


class Keys:
    def get_signing_key_from_jwt(self, token):
        return types.SimpleNamespace(key=KEY.public_key())


def browser_token(oid=ALICE, tid=TENANT, aud=CLIENT, azp=CLIENT, key=KEY, exp_in=3600, iss=None):
    claims = {"oid": oid, "tid": tid, "aud": aud, "azp": azp, "exp": int(time.time()) + exp_in,
              "iss": iss or f"https://login.microsoftonline.com/{tid}/v2.0"}
    return jwt.encode(claims, key, algorithm="RS256")


class Agent:
    def __init__(self):
        self.calls = []

    def __call__(self, payload, user_jwt_):
        self.calls.append(payload)
        return {"text": "Your calendar is clear.", "cards": [], "pending": []}


@pytest.fixture
def relay():
    jobs = []
    r = Relay(SETTINGS, None, FakeConnector(), jobs.append, Agent(), Store(FakeTable()),
              FakeTokens({ALICE: user_jwt(ALICE)}), signing.Signer(FakeKms(), "k"), entra=None,
              web_tokens=web.EntraAccessTokens(SETTINGS, keys=Keys()), history=memory.History(FakeMemory(), "mem-1"))
    r.jobs = jobs
    return r


def chat(relay, body, token=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return relay.handle({"resource": "/web/chat", "httpMethod": "POST", "headers": headers, "body": json.dumps(body)})


def result(relay, job, token):
    return relay.handle({"resource": "/web/result", "httpMethod": "GET", "headers": {"Authorization": f"Bearer {token}"},
                         "queryStringParameters": {"job": job}})


@pytest.mark.parametrize("token", [None, browser_token(key=OTHER), browser_token(tid="88888888-0000-0000-0000-000000000000"),
                                   browser_token(aud="someone-else"), browser_token(azp="11111111-0000-0000-0000-000000000000"),
                                   browser_token(exp_in=-1000), browser_token(iss="https://evil.test/v2.0"),
                                   browser_token(oid="not-a-guid")],
                         ids=["none", "bad_signature", "other_tenant", "wrong_audience", "other_client", "expired",
                              "wrong_issuer", "bad_oid"])
def test_anything_but_a_valid_employee_token_gets_401_with_bearer_challenge(relay, token):
    response = chat(relay, {"text": "hi"}, token)
    assert response["statusCode"] == 401 and response["headers"]["WWW-Authenticate"].startswith("Bearer")
    assert relay.jobs == []


def test_web_routes_fail_closed_without_a_verifier(relay):
    relay.web_tokens = None
    assert chat(relay, {"text": "hi"}, browser_token())["statusCode"] == 401


def test_message_runs_and_only_the_same_user_can_read_the_answer(relay):
    response = chat(relay, {"text": "What's on my calendar tomorrow?"}, browser_token())
    assert response["statusCode"] == 202
    job = json.loads(response["body"])["job"]
    relay.run_job(relay.jobs[0])
    got = json.loads(result(relay, job, browser_token())["body"])
    assert got["done"] is True and got["activities"][0]["text"] == "Your calendar is clear."
    assert result(relay, job, browser_token(oid=BOB))["statusCode"] == 404  # keyed by the caller's oid
    assert relay.connector.posts == []  # nothing goes to Teams
    assert relay.store.get_profile(ALICE) is None  # the Teams conversation reference is untouched


def test_sign_in_card_keeps_the_job_open_until_the_replay_answers(relay):
    relay.tokens = FakeTokens({})
    job = json.loads(chat(relay, {"text": "hi"}, browser_token())["body"])["job"]
    relay.run_job(relay.jobs[0])
    first = json.loads(result(relay, job, browser_token())["body"])
    assert first["done"] is False and "sign in" in json.dumps(first["activities"]).lower()
    relay.tokens = FakeTokens({ALICE: user_jwt(ALICE)})
    relay.run_job(relay.jobs[0])  # what the OAuth callback replays
    second = json.loads(result(relay, job, browser_token())["body"])
    assert second["done"] is True and len(second["activities"]) == 2


def test_card_click_becomes_a_card_action_job(relay):
    value = {"tandem_action": "start", "choice": "settings", "action_id": ""}
    assert chat(relay, {"value": value}, browser_token())["statusCode"] == 202
    assert relay.jobs[0]["type"] == "card_action" and relay.jobs[0]["data"] == value
    assert chat(relay, {"text": ""}, browser_token())["statusCode"] == 400


def test_page_has_strict_headers_and_static_serves_only_known_files(relay):
    page = relay.handle({"resource": "/web", "httpMethod": "GET"})
    csp = page["headers"]["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe" not in csp
    assert CLIENT in page["body"] and "<script>" not in page["body"]  # config is a JSON data block, not inline code
    ok = relay.handle({"resource": "/web/static/{file}", "httpMethod": "GET", "pathParameters": {"file": "app.js"}})
    assert ok["statusCode"] == 200 and "msal.PublicClientApplication" in ok["body"]
    for name in ("../relay.py", "SOURCES.md", "LICENSE-msal-browser", ""):
        bad = relay.handle({"resource": "/web/static/{file}", "httpMethod": "GET", "pathParameters": {"file": name}})
        assert bad["statusCode"] == 404


MD_CHECK = r"""
const md = require(process.argv[2]);
const t = md.parse("**QBR Prep Notes - Contoso:**\n- Lead with **$14.1M recovered**\n- You're *3 pts* below\n\n1. One\n2. `Two`\n\nSee [docs](https://example.com) and [bad](javascript:alert(1)) <img src=x onerror=1>");
const out = JSON.stringify(t);
const need = [t[0].t === "p" && t[0].lines[0][0].t === "b", t[1].t === "list" && !t[1].ordered && t[1].items.length === 2,
  t[1].items[0][1].t === "b" && t[1].items[1][1].t === "i", t[2].ordered && t[2].items[1][0].t === "code",
  out.includes('"href":"https://example.com"'), !out.includes('"href":"javascript'), out.includes("<img src=x onerror=1>")];
if (need.every(Boolean)) console.log("OK"); else { console.log(JSON.stringify(need), out); process.exit(1); }
"""


def test_markdown_renderer_formats_and_never_emits_markup(tmp_path):
    import shutil, subprocess  # nosec B404
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed")
    script = tmp_path / "check.js"
    script.write_text(MD_CHECK)
    md = str(web.STATIC_DIR / "md.js")
    run = subprocess.run(["node", str(script), md], capture_output=True, text=True, timeout=30)  # nosec B603 B607
    assert run.stdout.strip() == "OK", run.stdout + run.stderr
    source = (web.STATIC_DIR / "md.js").read_text() + (web.STATIC_DIR / "app.js").read_text()
    assert "innerHTML" not in source and "insertAdjacentHTML" not in source  # text only reaches the DOM as text


def test_a_web_job_near_the_timeout_finishes_with_a_failure_card(relay):  # no 10-minute wait
    response = chat(relay, {"text": "What's on my calendar tomorrow?"}, browser_token())
    job = json.loads(response["body"])["job"]
    real = relay.invoke_agent

    def slow(payload, user_jwt_):
        time.sleep(0.3)
        return real(payload, user_jwt_)
    relay.invoke_agent = slow
    relay.run_job(relay.jobs[0], remaining_ms=lambda: 15_050)
    got = json.loads(result(relay, job, browser_token())["body"])
    assert got["done"] is True and "took too long" in json.dumps(got["activities"])
    assert "Your calendar is clear." not in json.dumps(got["activities"])


def get(relay, path, token=None, method="GET"):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return relay.handle({"resource": path, "httpMethod": method, "headers": headers, "body": "{}"})


def said(relay, user, *turns):
    """Store turns in the user's current web conversation, as the agent does."""
    key = memory.history_session(user, relay.store.web_profile(user)["policy_session"])
    for role, text in turns:
        relay.history.add(user, key, role, text, extract=role == "USER")


def test_after_a_refresh_the_page_gets_the_same_conversation_for_that_user_only(relay):  # web history
    said(relay, ALICE, ("USER", "What's on my calendar tomorrow?"), ("ASSISTANT", "Your calendar is clear."))
    turns = json.loads(get(relay, "/web/history", browser_token())["body"])["turns"]
    assert turns == [{"role": "user", "text": "What's on my calendar tomorrow?"},
                     {"role": "assistant", "text": "Your calendar is clear."}]
    assert json.loads(get(relay, "/web/history", browser_token(oid=BOB))["body"])["turns"] == []  # keyed by the token


def test_new_chat_starts_an_empty_conversation_and_the_next_message_uses_it(relay):
    said(relay, ALICE, ("USER", "hello there"), ("ASSISTANT", "Hi"))
    before = relay.store.web_profile(ALICE)["policy_session"]
    assert get(relay, "/web/new", browser_token(), "POST")["statusCode"] == 200
    assert json.loads(get(relay, "/web/history", browser_token())["body"])["turns"] == []
    chat(relay, {"text": "What's on my calendar?"}, browser_token())
    relay.run_job(relay.jobs[-1])
    sent = relay.invoke_agent.calls[-1]
    assert sent["policy_session"] != before and sent["policy_session"] == relay.store.web_profile(ALICE)["policy_session"]


@pytest.mark.parametrize("path,method", [("/web/history", "GET"), ("/web/new", "POST")])
def test_history_and_new_chat_refuse_anything_but_a_valid_employee_token(relay, path, method):
    for token in (None, browser_token(key=OTHER), browser_token(tid="88888888-0000-0000-0000-000000000000")):
        assert get(relay, path, token, method)["statusCode"] == 401


def test_history_unavailable_still_lets_the_page_start(relay):
    relay.history.client.fail = True
    body = json.loads(get(relay, "/web/history", browser_token())["body"])
    assert body == {"turns": [], "unavailable": True, "alerts": []}


def test_the_page_offers_new_chat_and_loads_history_first():
    script = (web.STATIC_DIR / "app.js").read_text()
    assert 'call("GET", "web/history")' in script and 'call("POST", "web/new")' in script
    assert 'id="newchat"' in web.page(SETTINGS)["body"]


def test_history_shows_cards_as_grey_summaries_not_raw_markers():  # live: "[Card] ..." showed as text
    script = (web.STATIC_DIR / "app.js").read_text()
    assert 'bubble("summary", l.slice(7))' in script and 'startsWith("[Card] ")' in script
    assert ".msg.summary" in (web.STATIC_DIR / "app.css").read_text()



def test_earlier_chats_lists_only_the_callers_conversations_and_reopens_one(relay):
    chat(relay, {"text": "What is on my calendar?"}, browser_token())
    first = relay.store.web_profile(ALICE)["policy_session"]
    get(relay, "/web/new", browser_token(), "POST")
    chat(relay, {"text": "Draft a reply to Dana"}, browser_token())
    chats = json.loads(get(relay, "/web/chats", browser_token())["body"])["chats"]
    assert [c["title"] for c in chats] == ["Draft a reply to Dana", "What is on my calendar?"]
    assert json.loads(get(relay, "/web/chats", browser_token(oid=BOB))["body"])["chats"] == []
    opened = relay.handle({"resource": "/web/open", "httpMethod": "POST", "body": json.dumps({"session": first}),
                           "headers": {"Authorization": f"Bearer {browser_token()}"}})
    assert opened["statusCode"] == 200 and relay.store.web_profile(ALICE)["policy_session"] == first


def test_another_users_chat_cannot_be_opened(relay):
    chat(relay, {"text": "Bob's question"}, browser_token(oid=BOB))
    bobs = relay.store.web_profile(BOB)["policy_session"]
    opened = relay.handle({"resource": "/web/open", "httpMethod": "POST", "body": json.dumps({"session": bobs}),
                           "headers": {"Authorization": f"Bearer {browser_token()}"}})
    assert opened["statusCode"] == 404 and relay.store.web_profile(ALICE)["policy_session"] != bobs


def test_a_chat_is_named_by_its_first_real_message_not_the_pages_help(relay):  # seen live: every chat was "help"
    for text in ("help", "Hi!", "What is on my calendar?", "Draft a reply"):
        chat(relay, {"text": text}, browser_token())
    chats = json.loads(get(relay, "/web/chats", browser_token())["body"])["chats"]
    assert [c["title"] for c in chats] == ["What is on my calendar?"]
