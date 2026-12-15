# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import json
import time
import types

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from bot.relay import ISSUER, Relay
from tandem import config, gateway, signing
from tandem.state import WRITE_CATEGORIES, Store
from tests.fakes import ALICE, TENANT, FakeConnector, FakeKms, FakeTable, FakeTokens, user_jwt

BOT_ID = "11111111-2222-3333-4444-555555555555"
SERVICE_URL = "https://smba.trafficmanager.net/amer/"
SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KMS_KEY = "alias/tandem-approvals"
SETTINGS = config.load(env={
    "TANDEM_TABLE_NAME": "tandem-state", "TANDEM_BOT_APP_ID": BOT_ID, "TANDEM_TENANT_ID": TENANT,
    "TANDEM_ALLOWED_SERVICE_HOSTS": "smba.trafficmanager.net", "TANDEM_SIGNING_KEY_ID": KMS_KEY,
    "TANDEM_CALLBACK_URL": "https://api.test/prod/oauth/callback", "TANDEM_API_AUDIENCE": "api://c0c0a11e-0000-4000-8000-00000000a0a0"})


class FakeKeySet:
    """Serves the test public key with its endorsements, as Microsoft's key set would."""

    def __init__(self, endorsements=("msteams",)):
        self.endorsements = list(endorsements)

    def get_signing_key_from_jwt(self, token):
        return types.SimpleNamespace(key=SIGNING_KEY.public_key(), _jwk_data={"endorsements": self.endorsements})


def token(key=SIGNING_KEY, aud=BOT_ID, iss=ISSUER, service_url=SERVICE_URL, exp_in=600):
    claims = {"iss": iss, "aud": aud, "exp": int(time.time()) + exp_in}
    if service_url is not None:  # None: a Teams token without the claim (single-tenant bots)
        claims["serviceUrl"] = service_url
    return jwt.encode(claims, key, algorithm="RS256")


def activity(**overrides):
    base = {"type": "message", "id": "act-1", "channelId": "msteams", "serviceUrl": SERVICE_URL, "text": "Draft a reply",
            "from": {"id": "29:x", "aadObjectId": ALICE},
            "conversation": {"id": "a:conv-1", "tenantId": TENANT, "conversationType": "personal"}}
    return {**base, **overrides}


def event(body, auth=None):
    headers = {"Authorization": f"Bearer {auth}"} if auth else {}
    return {"resource": "/api/messages", "httpMethod": "POST", "headers": headers, "body": json.dumps(body),
            "isBase64Encoded": False}


class Agent:
    def __init__(self):
        self.calls, self.result = [], {"text": "Here you go.", "cards": [], "pending": []}

    def __call__(self, payload, user_jwt_):
        self.calls.append((payload, user_jwt_))
        if payload["type"] == "decide":
            return {"status": "done", "text": "", "cards": [{"result": "Saved to Drafts"}]}
        return self.result


@pytest.fixture
def relay():
    kms = FakeKms()
    agent, jobs = Agent(), []
    relay = Relay(SETTINGS, FakeKeySet(), FakeConnector(), jobs.append, agent, Store(FakeTable()),
                  FakeTokens({ALICE: user_jwt(ALICE)}), signing.Signer(kms, KMS_KEY), entra=None)
    relay.jobs, relay.agent = jobs, agent
    relay.verifier = signing.Verifier(FakeKms(kms.key, can_sign=False), KMS_KEY)
    return relay


@pytest.mark.parametrize("auth", [None, token(key=OTHER_KEY), token(aud="someone-else"), token(exp_in=-1000),
                                  token(iss="https://evil.test"),
                                  token(service_url="https://smba.trafficmanager.net/emea/")],
                         ids=["none", "bad_signature", "wrong_audience", "expired", "wrong_issuer", "service_url"])
def test_bad_or_missing_token_gets_401_and_never_reaches_agent(relay, auth):
    response = relay.handle(event(activity(), auth))
    assert response["statusCode"] == 401
    assert relay.jobs == [] and relay.connector.posts == []


def test_signing_key_without_msteams_endorsement_is_refused(relay):
    relay.keys = FakeKeySet(endorsements=["webchat"])
    assert relay.handle(event(activity(), token()))["statusCode"] == 403
    assert relay.jobs == []


@pytest.mark.parametrize("conversation", [
    {"id": "a:conv-1", "tenantId": "88888888-0000-0000-0000-000000000000", "conversationType": "personal"},
    {"id": "19:group", "tenantId": TENANT, "conversationType": "groupChat"}], ids=["other_tenant", "group_chat"])
def test_other_tenant_or_group_chat_gets_403(relay, conversation):
    assert relay.handle(event(activity(conversation=conversation), token()))["statusCode"] == 403
    assert relay.jobs == [] and relay.connector.posts == []


def test_valid_message_is_acknowledged_with_typing_within_3_seconds(relay):
    started = time.monotonic()
    response = relay.handle(event(activity(), token()))
    assert response["statusCode"] == 200 and time.monotonic() - started < 3
    assert relay.connector.posts == [(SERVICE_URL, "a:conv-1", {"type": "typing"})]
    assert relay.jobs[0]["type"] == "message" and relay.jobs[0]["traceparent"].startswith("00-")
    assert relay.agent.calls == []  # the agent runs in the async half


def test_message_goes_to_the_agent_with_the_user_jwt_and_policy_session(relay):
    relay.handle(event(activity(), token()))
    relay.run_job(relay.jobs[0])
    payload, sent_jwt = relay.agent.calls[0]
    assert sent_jwt == relay.tokens.tokens[ALICE] and payload["type"] == "message"
    assert payload["policy_session"] == relay.store.get_profile(ALICE)["policy_session"]


def test_teams_token_without_service_url_claim_is_accepted(relay):  # seen live from a single-tenant bot
    relay.tokens = FakeTokens({})
    relay.handle(event(activity(), token(service_url=None)))
    assert len(relay.jobs) == 1
def test_missing_user_token_gives_the_sign_in_card(relay):
    relay.tokens = FakeTokens({})
    relay.handle(event(activity(), token()))
    relay.run_job(relay.jobs[0])
    card = relay.connector.posts[-1][2]["attachments"][0]["content"]
    assert card["actions"][0]["type"] == "Action.OpenUrl" and card["actions"][0]["url"].startswith("https://signin.test")
    assert relay.agent.calls == []
    stored = [i for (pk, _), i in relay.store.table.items.items() if pk.startswith("AUTH#")]
    assert stored[0]["user_id"] == ALICE and stored[0]["request"]["text"] == "Draft a reply"


def test_card_click_is_signed_and_forwarded_to_decide(relay):
    pending = relay.store.create_pending(ALICE, "reply", {"messageId": "m1", "comment": "Hi"}, {"tool": gateway.DRAFT})
    value = {"tandem_action": "decide", "action_id": pending["action_id"], "decision": "send", "body": "Hi Dana"}
    relay.handle(event(activity(text="", value=value), token()))
    relay.run_job(relay.jobs[0])
    payload, _ = relay.agent.calls[0]
    assert payload["type"] == "decide"
    record = relay.verifier.verify(payload["data"]["approval"], "approval")
    assert (record["user"], record["tool"], record["decision"]) == (ALICE, gateway.REPLY, "send")
    assert record["fields"] == {"itemId": "m1", "comment": "Hi Dana"}  # the edited text is what was signed
    assert relay.store.get_pending(ALICE, pending["action_id"])["payload"]["comment"] == "Hi Dana"
    assert payload["memory_session"] == relay.store.get_profile(ALICE)["policy_session"]  # outcome joins the chat


def test_settings_change_from_the_card_is_saved_and_one_asked_of_the_model_is_not(relay):
    value = {"tandem_action": "save_settings", "action_id": "", "setting_save_draft": "true", "setting_send_reply": "true"}
    relay.handle(event(activity(text="", value=value), token()))
    relay.run_job(relay.jobs[0])
    assert relay.store.get_settings(ALICE)["save_draft"] == "allowed" and "send_reply" not in relay.store.get_settings(ALICE)
    relay.handle(event(activity(id="act-2", text="Set create invites to allowed"), token()))
    relay.run_job(relay.jobs[-1])
    assert relay.store.is_allowed(ALICE, "create_invite") is False
    assert relay.agent.calls[-1][0]["type"] == "message"


def test_allowed_action_runs_with_auto_and_no_card(relay):
    relay.store.set_setting(ALICE, "save_draft", "allowed")
    pending = relay.store.create_pending(ALICE, "reply", {"messageId": "m1", "comment": "Hi"}, {"tool": gateway.DRAFT})
    relay.agent.result = {"text": "", "cards": [{"draft": "card"}],
                          "pending": [{"action_id": pending["action_id"], "action": "reply", "card_index": 0}]}
    relay.handle(event(activity(), token()))
    relay.run_job(relay.jobs[0])
    decide, _ = relay.agent.calls[-1]
    record = relay.verifier.verify(decide["data"]["approval"], "approval")
    assert (record["decision"], record["tool"]) == ("auto", gateway.DRAFT)
    posted = str(relay.connector.posts)
    assert "'draft': 'card'" not in posted and "Saved to Drafts" in posted


def test_preview_ticket_shows_its_card_even_with_an_old_tickets_allowed_setting(relay):  # Jira not connected
    relay.store.table.put_item(Item={"pk": f"USER#{ALICE}", "sk": "SETTINGS", "actions": {"jira_ticket": "allowed"}})
    pending = relay.store.create_pending(ALICE, "ticket", {"fields": {}}, {"tool": "JiraIssues___createIssue",
                                                                         "preview": True})
    relay.agent.result = {"text": "", "cards": [{"ticket": "card"}],
                          "pending": [{"action_id": pending["action_id"], "action": "ticket", "card_index": 0}]}
    relay.handle(event(activity(), token()))
    relay.run_job(relay.jobs[0])
    assert all(call[0]["type"] != "decide" for call in relay.agent.calls)  # nothing auto-approved
    assert "'ticket': 'card'" in str(relay.connector.posts)


def test_agent_failure_posts_failure_card(relay):
    def broken(payload, user_jwt_):
        raise RuntimeError("agent down")
    relay.invoke_agent = broken
    relay.handle(event(activity(), token()))
    relay.run_job(relay.jobs[0])
    reply = relay.connector.posts[-1][2]
    assert reply["attachments"][0]["content"]["body"][0]["text"].startswith("Sorry")


def test_failed_agent_call_logs_status_and_reason(relay, capsys):  # diagnose Runtime rejections from the log
    import httpx
    def rejected(payload, user_jwt_):
        request = httpx.Request("POST", "https://bedrock-agentcore.us-east-1.amazonaws.com/runtimes/x/invocations")
        raise httpx.HTTPStatusError("424", request=request,
                                    response=httpx.Response(424, text='{"message":"Runtime health check failed"}'))
    relay.invoke_agent = rejected
    relay.handle(event(activity(), token()))
    relay.run_job(relay.jobs[0])
    logged = capsys.readouterr().out
    assert "HTTPStatusError 424" in logged and "health check failed" in logged
    assert "health check failed" not in str(relay.connector.posts)  # the user sees the failure card, not the reason


def test_runtime_session_id_changes_with_the_agent_code_version():  # live: warm sessions kept running old code
    from bot.relay import AgentInvoker
    import dataclasses

    class Http:
        def __init__(self):
            self.headers = None

        def post(self, url, content, headers):
            self.headers = headers
            return types.SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"text": "ok"})

    payload = {"user_id": ALICE, "session_id": "a" * 64, "type": "message"}
    sessions = []
    for version in ("", "abc123def456"):
        http = Http()
        settings = dataclasses.replace(SETTINGS, agent_code_version=version, agent_runtime_arn="arn:aws:x:runtime/r")
        AgentInvoker(settings, http=http)(dict(payload), "jwt")
        sessions.append(http.headers["X-Amzn-Bedrock-AgentCore-Runtime-Session-Id"])
    assert sessions == ["a" * 64, "a" * 64 + "-abc123def456"]


def _slow_agent(relay, seconds):
    real = relay.agent

    def slow(payload, user_jwt_):
        time.sleep(seconds)
        return real(payload, user_jwt_)
    relay.invoke_agent = slow


def test_a_job_near_the_lambda_timeout_gets_one_failure_card_and_no_late_answer(relay):
    relay.handle(event(activity(), token()))
    _slow_agent(relay, 0.3)
    relay.run_job(relay.jobs[0], remaining_ms=lambda: 15_050)  # the guard fires after about 0.05 s
    messages = [a for _, _, a in relay.connector.posts if a["type"] == "message"]
    assert len(messages) == 1 and "took too long" in json.dumps(messages[0])
    assert "Here you go." not in json.dumps(relay.connector.posts)


def test_a_job_with_time_left_gets_only_its_answer(relay):
    relay.handle(event(activity(), token()))
    relay.run_job(relay.jobs[0], remaining_ms=lambda: 200_000)
    messages = [a for _, _, a in relay.connector.posts if a["type"] == "message"]
    assert [m.get("text") for m in messages] == ["Here you go."]


def test_a_failed_teams_post_is_logged_and_the_rest_still_go(relay, capsys):
    relay.agent.result = {"text": "Here you go.", "cards": [{"contentType": "x"}], "pending": []}
    relay.handle(event(activity(), token()))
    posted, real_post = [], relay.connector.post

    def flaky(service_url, conversation_id, activity_):
        if activity_.get("text") == "Here you go.":
            raise ConnectionError("Bot Connector 503")
        posted.append(activity_)
        return real_post(service_url, conversation_id, activity_)
    relay.connector.post = flaky
    relay.run_job(relay.jobs[0])
    assert [a.get("attachments") for a in posted] == [[{"contentType": "x"}]]
    logged = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    assert {"action": "relay_post", "result": "error", "error_type": "ConnectionError"}.items() <= next(
        r for r in logged if r.get("action") == "relay_post").items()


def _card_click(relay, value):
    relay.handle(event(activity(text="", value=value), token()))
    relay.run_job(relay.jobs[-1])
    return relay.connector.posts[-1][2]


def test_cancel_stops_open_approvals_and_the_session_and_reports_what_started(relay):
    stopped = []
    relay.invoke_agent.stop = lambda payload, jwt_: stopped.append(payload["user_id"])
    store = relay.store
    waiting = store.create_pending(ALICE, "reply", {"messageId": "m1", "comment": "Hi"}, {"tool": gateway.DRAFT})
    started = store.create_pending(ALICE, "invite", {"subject": "Plan"}, {"tool": "GraphCalendar___createEvent"})
    store.claim_pending(ALICE, started["action_id"])  # already running
    relay.handle(event(activity(text="Cancel"), token()))
    relay.run_job(relay.jobs[-1])
    shown = json.dumps(relay.connector.posts[-1][2])
    assert store.get_pending(ALICE, waiting["action_id"])["status"] == "cancelled"
    assert store.get_pending(ALICE, started["action_id"])["status"] == "running"  # never hidden, never undone
    assert "Stopped before anything was sent" in shown and "Already started" in shown and stopped == [ALICE]
    assert relay.agent.calls == []  # the model never sees the cancel


def test_a_request_that_mentions_cancel_is_not_a_cancel(relay):
    pending = relay.store.create_pending(ALICE, "reply", {"messageId": "m1", "comment": "Hi"}, {"tool": gateway.DRAFT})
    relay.handle(event(activity(text="Cancel my 3pm meeting"), token()))
    relay.run_job(relay.jobs[-1])
    assert relay.store.get_pending(ALICE, pending["action_id"])["status"] == "pending" and relay.agent.calls


def test_the_cancel_button_on_a_card_cancels_that_action_only(relay):
    pending = relay.store.create_pending(ALICE, "reply", {"messageId": "m1", "comment": "Hi"}, {"tool": gateway.DRAFT})
    other = relay.store.create_pending(ALICE, "reply", {"messageId": "m2", "comment": "Yo"}, {"tool": gateway.DRAFT})
    reply = _card_click(relay, {"tandem_action": "decide", "action_id": pending["action_id"], "decision": "cancel"})
    assert "Cancelled" in reply["text"]
    assert relay.store.get_pending(ALICE, pending["action_id"])["status"] == "cancelled"
    assert relay.store.get_pending(ALICE, other["action_id"])["status"] == "pending"


def test_remove_rule_sets_the_action_back_to_ask_first(relay):
    relay.store.set_setting(ALICE, "save_draft", "allowed")
    _card_click(relay, {"tandem_action": "remove_rule", "action_id": "", "rule": "save_draft"})
    assert relay.store.is_allowed(ALICE, "save_draft") is False


def test_admin_locks_apply_to_the_next_action_without_a_deploy(relay):
    relay.store.set_setting(ALICE, "save_draft", "allowed")
    admin = {}
    relay.admin = lambda: admin
    pending = relay.store.create_pending(ALICE, "reply", {"messageId": "m1", "comment": "Hi"}, {"tool": gateway.DRAFT})
    admin["no_auto"] = ["save_draft"]
    result = relay._run_allowed({"user_id": ALICE, "trace_id": "t"}, {"pending": [
        {"action_id": pending["action_id"], "card_index": 0}], "cards": [{"card": 1}]}, "jwt")
    assert result["cards"] == [{"card": 1}]  # the card stays: no automatic run
    admin["disabled"] = ["save_draft"]
    reply = _card_click(relay, {"tandem_action": "decide", "action_id": pending["action_id"], "decision": "save_draft"})
    assert "turned this action off" in reply["text"] and relay.agent.calls == []
    _card_click(relay, {"tandem_action": "save_settings", "action_id": "", "setting_save_draft": "true"})
    assert "turned off by your admin" in json.dumps(relay.connector.posts[-1][2])


def test_unreadable_admin_settings_turn_automatic_actions_off(relay):  # fail safe
    def broken():
        raise RuntimeError("table unavailable")
    relay.admin = broken
    assert set(relay._admin()["no_auto"]) == set(WRITE_CATEGORIES)


def test_invites_posts_and_jira_never_run_without_a_click_even_with_old_allowed_settings(relay):
    # Saved before Allowed was limited; a crafted email might also have steered the model to an outside attendee.
    relay.store.table.put_item(Item={"pk": f"USER#{ALICE}", "sk": "SETTINGS", "actions": {
        "create_invite": "allowed", "post_teams": "allowed", "jira_ticket": "allowed"}})
    tools = (("invite", "GraphCalendar___createEvent"), ("teams_post", "GraphTeams___postChatMessage"),
             ("ticket", "JiraIssues___createIssue"), ("comment", gateway.COMMENT))
    made = [relay.store.create_pending(ALICE, action, {"subject": "Q3 numbers", "attendees": ["eve@evil.test"]},
                                       {"tool": tool}) for action, tool in tools]
    result = relay._run_allowed({"user_id": ALICE, "trace_id": "t"}, {"cards": [{"n": i} for i in range(4)], "pending": [
        {"action_id": p["action_id"], "card_index": i} for i, p in enumerate(made)]}, "jwt")
    assert result["cards"] == [{"n": i} for i in range(4)] and relay.agent.calls == []  # every card stays
    for _, tool in tools:
        with pytest.raises(ValueError):  # the relay can't even sign an automatic approval for them
            signing.approval(ALICE, "a", tool, "auto", "h" * 64, {"itemId": "x"})


def test_files_are_saved_without_a_click_only_into_the_tandem_folder(relay):
    relay.store.set_setting(ALICE, "file_write", "allowed")
    upload = {"tool": "GraphFiles___createUploadSession"}
    shared = relay.store.create_pending(ALICE, "file", {"path": "Shared with partner/q3.xlsx"}, upload)
    mine = relay.store.create_pending(ALICE, "file", {"path": "Tandem/q3.xlsx"}, upload)
    result = relay._run_allowed({"user_id": ALICE, "trace_id": "t"}, {"cards": [{"shared": 1}, {"mine": 1}], "pending": [
        {"action_id": shared["action_id"], "card_index": 0}, {"action_id": mine["action_id"], "card_index": 1}]}, "jwt")
    assert result["cards"][0] == {"shared": 1}  # another folder (maybe shared): the card stays
    (call,) = relay.agent.calls
    assert call[0]["type"] == "decide" and call[0]["data"]["approval"]["record"]["action_id"] == mine["action_id"]
