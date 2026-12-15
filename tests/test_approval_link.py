# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Jira approval link: only the approver named in the relay-signed watch can see or decide it, the
decision is relay-signed and used once, the outcome is never taken unsigned, and the admin switch stops it."""
import json
import time
import types

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from bot import web
from bot.relay import Relay
from lambdas.approvals.handler import record_approval
from lambdas.jobs import handler as jobs_handler
from tandem import agent, config, gateway, signing
from tandem.state import Store, canonical
from tests.fakes import (ALICE, BOB, TENANT, FakeConnector, FakeGateway, FakeKms, FakeTable, FakeTokens,
                         approvals_target, mcp_result, user_jwt)

CLIENT = "5eed0000-0000-4000-8000-00000000c0c0"
MALLORY = "00000000-0000-0000-0000-0000000ba11e"
KEY_ID = "alias/tandem-approvals"
BROWSER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
WATCH_ID = "a1b2c3d4e5f6"
LINK = {"approve": WATCH_ID, "ticket": "TANDEM-7", "from": ALICE}
SETTINGS = config.load(env={
    "TANDEM_TABLE_NAME": "tandem-state", "TANDEM_BOT_APP_ID": "11111111-2222-3333-4444-555555555555",
    "TANDEM_TENANT_ID": TENANT, "TANDEM_ALLOWED_SERVICE_HOSTS": "smba.trafficmanager.net",
    "TANDEM_SIGNING_KEY_ID": KEY_ID, "TANDEM_CALLBACK_URL": "https://api.test/prod/oauth/callback",
    "TANDEM_API_AUDIENCE": f"api://{CLIENT}", "TANDEM_GATEWAY_URL": "https://gw.test/mcp"})


class Keys:
    def get_signing_key_from_jwt(self, token):
        return types.SimpleNamespace(key=BROWSER_KEY.public_key())


def browser_token(oid=BOB, tid=TENANT):
    claims = {"oid": oid, "tid": tid, "aud": CLIENT, "azp": CLIENT, "exp": int(time.time()) + 3600,
              "iss": f"https://login.microsoftonline.com/{tid}/v2.0"}
    return jwt.encode(claims, BROWSER_KEY, algorithm="RS256")


@pytest.fixture
def world():
    store, kms = Store(FakeTable()), FakeKms()
    signer, verifier = signing.Signer(kms, KEY_ID), signing.Verifier(FakeKms(kms.key, can_sign=False), KEY_ID)
    store.put_watch(ALICE, signer.sign(signing.watch(ALICE, WATCH_ID, "TANDEM-7", "cloud-1",
                                                     {"approve": "31", "reject": "41"}, "In Review", BOB,
                                                     "bob@contoso.test")))
    store.put_profile(ALICE, "https://smba.trafficmanager.net/amer/", "a:conv-1")
    server = FakeGateway({
        gateway.APPROVAL_TOOL: approvals_target(store, verifier),
        "JiraIssues___getIssue": mcp_result({"fields": {"status": {"name": "In Review"}}}),
        "JiraIssues___getTransitions": mcp_result({"transitions": [{"id": "31"}, {"id": "41"}]}),
        gateway.TRANSITION: mcp_result({}), gateway.COMMENT: mcp_result({"id": "c1"})})
    runtime = agent.Runtime(SETTINGS, store, verifier, mcp_factory=lambda **kw: server.client(kw["headers"]))
    admin, queued = {}, []
    relay = Relay(SETTINGS, None, FakeConnector(), queued.append,
                  lambda payload, jwt_: runtime.handle(payload, {"Authorization": f"Bearer {jwt_}"}), store,
                  FakeTokens({ALICE: user_jwt(ALICE)}), signer, entra=None,
                  web_tokens=web.EntraAccessTokens(SETTINGS, keys=Keys()), admin=lambda: admin, verifier=verifier)
    return types.SimpleNamespace(store=store, server=server, relay=relay, admin=admin, queued=queued,
                                 verifier=verifier, signer=signer)


def page(w, oid=BOB, token=None, **params):
    token = token if token is not None else browser_token(oid)
    return w.relay.handle({"resource": "/web/approval", "httpMethod": "GET",
                           "headers": {"Authorization": f"Bearer {token}"} if token else {},
                           "queryStringParameters": {**LINK, **params}})


def decide(w, outcome="approve", oid=BOB, **params):
    return w.relay.handle({"resource": "/web/approval", "httpMethod": "POST",
                           "headers": {"Authorization": f"Bearer {browser_token(oid)}"},
                           "body": json.dumps({**LINK, **params, "outcome": outcome})})


def run_queued(w):
    for job in list(w.queued):
        w.relay.run_job(job)
    w.queued.clear()


def moves(w):
    return [c for c in w.server.calls if c["name"] == gateway.TRANSITION and c["ok"]]


def told(w):
    return json.dumps([p[2] for p in w.relay.connector.posts])


def test_the_approver_signs_in_decides_and_the_ticket_moves_once(world):
    shown = page(world)
    assert shown["statusCode"] == 200
    assert json.loads(shown["body"]) == {
        "ticket": "TANDEM-7", "from_status": "In Review", "status": "active", "expires": json.loads(shown["body"])["expires"],
        "outcomes": [{"outcome": "approve", "to": "Approved"}, {"outcome": "reject", "to": "Rejected"}]}
    assert decide(world)["statusCode"] == 202
    run_queued(world)
    (moved,) = moves(world)
    assert moved["args"] == {"issueIdOrKey": "TANDEM-7", "transition": {"id": "31"}}
    assert any(c["name"] == gateway.COMMENT and c["ok"] for c in world.server.calls)
    assert world.store.get_watch(ALICE, "TANDEM-7")["status"] == "consumed"
    assert "Moved TANDEM-7 after bob@contoso.test approved it" in told(world)
    assert decide(world)["statusCode"] == 409 and world.queued == []  # decided: the link can't be used again


@pytest.mark.parametrize("oid", [MALLORY, ALICE], ids=["someone_else", "the_requester"])
def test_anyone_but_the_named_approver_learns_nothing_and_changes_nothing(world, oid):
    assert page(world, oid)["statusCode"] == 404 and json.loads(page(world, oid)["body"]) == {"error": "not found"}
    assert decide(world, oid=oid)["statusCode"] == 404
    assert world.queued == [] and world.server.calls == []


def test_bad_tokens_and_links_are_refused(world):
    # B106: an empty token is the case under test, not a credential.
    assert page(world, token="")["statusCode"] == 401  # nosec B106
    assert page(world, token=browser_token(tid="88888888-0000-0000-0000-000000000000"))["statusCode"] == 401
    assert page(world, **{"from": "not-a-guid"})["statusCode"] == 400
    assert page(world, approve="ffffffffffff")["statusCode"] == 404  # another watch id: same answer as a stranger
    world.relay.verifier = None  # not configured: fail closed
    assert page(world)["statusCode"] == 404


def test_a_forged_stored_watch_is_never_shown(world):
    item = world.store.table.items[(f"USER#{ALICE}", "WATCH#TANDEM-7")]
    item["signed"] = {**item["signed"], "record": {**item["signed"]["record"], "approver_oid": MALLORY}}
    assert page(world, MALLORY)["statusCode"] == 404 and page(world)["statusCode"] == 404


def test_a_replayed_or_tampered_decision_moves_nothing_more(world):
    assert decide(world)["statusCode"] == 202
    (job,) = world.queued
    tampered = json.loads(json.dumps(job))
    tampered["data"]["decision"]["record"]["outcome"] = "reject"
    world.relay.run_job(tampered)  # signature no longer matches: refused before any Jira call
    assert moves(world) == [] and world.store.get_watch(ALICE, "TANDEM-7")["status"] == "active"
    world.relay.run_job(job)
    world.relay.run_job(job)  # the same signed decision again: watch consumed, nonce spent
    assert len(moves(world)) == 1


def test_the_approvals_target_never_takes_an_unsigned_outcome(world):
    watch = world.store.get_watch(ALICE, "TANDEM-7")["signed"]
    event = {"watch": canonical(watch["record"]).decode(), "signature": watch["signature"]}
    assert record_approval({**event, "outcome": "approve"}, world.store, world.verifier)["approved"] is False
    other = world.signer.sign(signing.watch_decision(ALICE, "ffffffffffff", "TANDEM-7", "approve", BOB))
    assert record_approval({**event, "decision": canonical(other["record"]).decode(),
                            "decision_signature": other["signature"]}, world.store, world.verifier)["approved"] is False
    mine = world.signer.sign(signing.watch_decision(ALICE, WATCH_ID, "TANDEM-7", "approve", BOB))
    ok = {**event, "decision": canonical(mine["record"]).decode(), "decision_signature": mine["signature"]}
    assert record_approval(ok, world.store, world.verifier)["transitionId"] == "31"
    assert world.store.get_watch(ALICE, "TANDEM-7")["status"] == "consumed"


def test_jira_switched_off_refuses_the_decision_before_and_after_the_click(world):
    world.admin["disabled"] = ["jira_ticket"]
    response = decide(world)
    assert response["statusCode"] == 403 and "turned off by your admin" in response["body"] and world.queued == []
    world.admin["disabled"] = []
    assert decide(world)["statusCode"] == 202
    world.admin["disabled"] = ["jira_ticket"]  # switched off while the decision was on its way
    run_queued(world)
    assert moves(world) == [] and "turned off by your admin" in told(world)
    assert world.store.get_watch(ALICE, "TANDEM-7")["status"] == "active"  # decided later if switched back on


def test_the_approval_email_click_is_refused_while_jira_is_off(world):
    pending = world.store.create_pending(ALICE, "email_approval", {"message": {"subject": "s"}, "_watch": {}},
                                         {"tool": gateway.SEND_MAIL})
    world.admin["disabled"] = ["jira_ticket"]
    reply = world.relay._click({"user_id": ALICE, "trace_id": "t"}, {"action_id": pending["action_id"],
                                                                     "decision": "enable"}, "jwt")
    assert "turned this action off" in reply["text"] and world.server.calls == []
    assert gateway.auto_tool(pending) is None  # and it never runs without a click


def test_the_requester_must_sign_in_again_first(world):
    world.relay.tokens = FakeTokens({})
    response = decide(world)
    assert response["statusCode"] == 409 and json.loads(response["body"])["error"] == "sign_in"
    assert world.queued == [] and "sign-in has expired" in told(world)


def test_after_a_jira_failure_the_approver_can_decide_again(world):
    world.server.responses[gateway.TRANSITION] = mcp_result(text="Jira 503", error=True)
    decide(world)
    run_queued(world)
    assert world.store.get_watch(ALICE, "TANDEM-7")["status"] == "active" and "link still works" in told(world)
    world.server.responses[gateway.TRANSITION] = mcp_result({})
    decide(world)
    run_queued(world)
    assert world.store.get_watch(ALICE, "TANDEM-7")["status"] == "consumed"


def test_the_jobs_lambda_runs_only_the_cms_alert():
    assert jobs_handler.handler({}, None) == {"status": "ignored"}
    assert jobs_handler.handler({"job": "watch"}, None) == {"status": "ignored"}
