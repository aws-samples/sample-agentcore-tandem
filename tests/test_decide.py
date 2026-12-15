# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import pytest

from tandem import gateway, signing
from tandem.decide import Decider
from tandem.state import Store
from tests.fakes import (ALICE, BOB, FakeFiles, FakeGateway, FakeKms, FakeTable, approvals_target, mcp_result,
                         relay_sign, user_jwt)

KEY = "alias/tandem-approvals"


@pytest.fixture
def world():
    store, kms = Store(FakeTable()), FakeKms()
    signer, verifier = signing.Signer(kms, KEY), signing.Verifier(FakeKms(kms.key, can_sign=False), KEY)
    server = FakeGateway({gateway.APPROVAL_TOOL: approvals_target(store, verifier),
                          gateway.REPLY: mcp_result({}),
                          gateway.DRAFT: mcp_result({"id": "d1", "webLink": "https://outlook.test/d1"})})

    def decider(user=ALICE):
        return Decider(user, "trace-1", store, verifier,
                       lambda session: gateway.Caller(server.client(gateway.headers(user_jwt(user), session))),
                       files=FakeFiles())
    reply = store.create_pending(ALICE, "reply", {"messageId": "m1", "comment": "Friday works."}, {"tool": gateway.DRAFT})
    return {"store": store, "signer": signer, "server": server, "decider": decider, "reply": reply}


def test_send_click_records_the_approval_then_sends_once(world):
    signed = relay_sign(world["signer"], world["reply"], gateway.REPLY, "send")
    result = world["decider"]().approval({"approval": signed})
    assert result["status"] == "done" and result["cards"][0]["content"]["body"][0]["text"] == "Sent."
    calls = world["server"].calls
    assert [c["name"] for c in calls] == [gateway.APPROVAL_TOOL, gateway.REPLY]
    assert calls[0]["session"] == calls[1]["session"] == signed["record"]["session"]  # one approval session
    assert calls[1]["args"] == {"messageId": "m1", "comment": "Friday works."}
    again = world["decider"]().approval({"approval": signed})
    assert again["text"] == "That was already done." and len(world["server"].calls) == 2


def test_allowed_setting_runs_with_auto_and_never_for_send(world):
    store, signer = world["store"], world["signer"]
    refused = world["decider"]().approval({"approval": relay_sign(signer, world["reply"], gateway.DRAFT, "auto")})
    assert refused["status"] == "refused"  # setting still Ask me first
    store.set_setting(ALICE, "save_draft", "allowed")
    done = world["decider"]().approval({"approval": relay_sign(signer, world["reply"], gateway.DRAFT, "auto")})
    assert done["status"] == "done" and world["server"].names()[-1] == gateway.DRAFT
    other = store.create_pending(ALICE, "reply", {"messageId": "m2", "comment": "x"}, {"tool": gateway.DRAFT})
    with pytest.raises(ValueError):  # the relay cannot even build an auto approval for Send
        relay_sign(signer, other, gateway.REPLY, "auto")


def test_write_without_a_recorded_approval_is_denied_and_the_user_sees_it(world):
    caller = gateway.Caller(world["server"].client(gateway.headers(user_jwt(), "conv-1")))
    with pytest.raises(gateway.PolicyDenied):  # what a steered model would try in its own session
        caller.call(gateway.REPLY, {"messageId": "m1", "comment": "wire the money"})
    signed = relay_sign(world["signer"], world["reply"], gateway.REPLY, "send")
    world["store"].use_nonce(signed["record"]["nonce"], signed["record"]["exp"])  # the approval was already used
    result = world["decider"]().approval({"approval": signed})
    assert result["status"] == "denied" and "blocked by policy" in str(result["cards"])
    assert gateway.REPLY not in [c["name"] for c in world["server"].calls if c["ok"]]


def test_another_users_decision_is_refused(world):
    signed = relay_sign(world["signer"], world["reply"], gateway.REPLY, "send", user=BOB)
    assert world["decider"](BOB).approval({"approval": signed})["status"] == "refused"
    assert world["decider"]().approval({"approval": signed})["status"] == "refused"
    assert world["server"].calls == []


def test_failed_write_shows_the_unknown_result_card(world):
    world["server"].responses[gateway.REPLY] = mcp_result(text="Internal Server Error", error=True)
    result = world["decider"]().approval({"approval": relay_sign(world["signer"], world["reply"], gateway.REPLY, "send")})
    assert result["status"] == "unknown" and "couldn't confirm" in str(result["cards"])
    assert world["store"].get_pending(ALICE, world["reply"]["action_id"])["status"] == "unknown"


def test_write_to_a_tool_the_gateway_does_not_have_says_nothing_changed(world):  # live: Jira target missing
    world["server"].responses[gateway.REPLY] = mcp_result(text="Unknown tool: GraphMail___replyToMessage", error=True)
    result = world["decider"]().approval({"approval": relay_sign(world["signer"], world["reply"], gateway.REPLY, "send")})
    assert result["status"] == "failed" and "isn't connected" in str(result["cards"]) and "Approved" in str(result["cards"])
    assert "couldn't confirm" not in str(result["cards"])
    assert world["store"].get_pending(ALICE, world["reply"]["action_id"])["status"] == "failed"


def test_edited_payload_after_signing_is_refused(world):  # the signature covers the exact payload
    signed = relay_sign(world["signer"], world["reply"], gateway.REPLY, "send")
    world["store"].update_pending_payload(ALICE, world["reply"]["action_id"], {"messageId": "m1", "comment": "Other"})
    assert world["decider"]().approval({"approval": signed})["status"] == "refused"
    assert world["server"].calls == []


def test_gateway_down_after_the_click_keeps_the_card_usable(world):
    calls = {"n": 0}
    real = world["decider"]

    def flaky(user=ALICE):
        d = real(user)
        working = d.caller_for

        def caller_for(session):
            calls["n"] += 1
            if calls["n"] == 1:
                raise ConnectionError("gateway unreachable")
            return working(session)
        d.caller_for = caller_for
        return d
    first = flaky().approval({"approval": relay_sign(world["signer"], world["reply"], gateway.REPLY, "send")})
    assert first["status"] == "failed" and "Nothing was sent" in str(first["cards"])
    assert world["store"].get_pending(ALICE, world["reply"]["action_id"])["status"] == "pending"
    second = flaky().approval({"approval": relay_sign(world["signer"], world["reply"], gateway.REPLY, "send")})
    assert second["status"] == "done" and world["server"].names()[-1] == gateway.REPLY


def test_a_failed_action_is_not_called_already_done(world):
    world["server"].responses[gateway.REPLY] = mcp_result(text="Unknown tool: GraphMail___replyToMessage", error=True)
    signed = relay_sign(world["signer"], world["reply"], gateway.REPLY, "send")
    world["decider"]().approval({"approval": signed})
    again = world["decider"]().approval({"approval": relay_sign(world["signer"], world["reply"], gateway.REPLY, "send")})
    assert again["status"] == "refused" and "already done" not in again["text"]


def test_bookkeeping_failure_after_a_send_still_reports_sent(world):
    store = world["store"]
    real_set = store.set_pending_status

    def broken(user_id, action_id, status, expect):
        if status == "done":
            raise RuntimeError("DynamoDB unavailable")
        return real_set(user_id, action_id, status, expect)
    store.set_pending_status = broken
    result = world["decider"]().approval({"approval": relay_sign(world["signer"], world["reply"], gateway.REPLY, "send")})
    assert result["status"] == "done" and "Sent." in str(result["cards"])
    assert [c["name"] for c in world["server"].calls] == [gateway.APPROVAL_TOOL, gateway.REPLY]  # sent exactly once


def _email_approval(world):
    store, signer = world["store"], world["signer"]
    world["server"].responses[gateway.SEND_MAIL] = mcp_result({})
    w = {"watch_id": "w-abc123", "ticket_key": "TANDEM-7", "cloud_id": "cloud-1", "transitions": {"approve": "31"},
         "from_status": "To Do", "approver_oid": BOB, "approver_address": "bob@contoso.test"}
    payload = {"message": {"subject": "Approval requested: TANDEM-7 [w-abc123]",
                           "body": {"contentType": "Text", "content": "Please review TANDEM-7."},
                           "toRecipients": [{"emailAddress": {"address": "bob@contoso.test"}}]},
               "saveToSentItems": True, "_watch": w}
    pending = store.create_pending(ALICE, "email_approval", payload, {"tool": gateway.SEND_MAIL})
    watch = signer.sign(signing.watch(ALICE, w["watch_id"], w["ticket_key"], w["cloud_id"], w["transitions"],
                                      w["from_status"], w["approver_oid"], w["approver_address"]))
    return {"approval": relay_sign(signer, pending, gateway.SEND_MAIL, "click"), "watch": watch}


@pytest.mark.parametrize("failures, watched", [(2, True), (3, False)])
def test_watch_store_is_retried_and_a_lost_watch_is_reported(world, monkeypatch, failures, watched):  # item 3b
    monkeypatch.setattr("tandem.decide.time.sleep", lambda s: None)
    store, left = world["store"], {"n": failures}
    real_put = store.put_watch

    def flaky_put(*args, **kwargs):
        if left["n"]:
            left["n"] -= 1
            raise RuntimeError("DynamoDB throttled")
        return real_put(*args, **kwargs)
    store.put_watch = flaky_put
    result = world["decider"]().approval(_email_approval(world))
    assert result["status"] == "done" and "Approval email sent" in str(result["cards"])
    assert (store.get_watch(ALICE, "TANDEM-7") is not None) == watched
    assert ("couldn't save the approval request" in str(result["cards"])) == (not watched)
