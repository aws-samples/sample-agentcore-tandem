# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
from tandem import signing
from tandem.state import canonical
from lambdas.approvals.handler import record_approval
from tandem.state import Store
from tests.fakes import ALICE, FakeKms, FakeTable

KEY = "alias/tandem-approvals"


def setup():
    store, kms = Store(FakeTable()), FakeKms()
    return store, signing.Signer(kms, KEY), signing.Verifier(FakeKms(kms.key, can_sign=False), KEY)


def event(signed, **extra):
    kind = signed["record"]["type"]
    return {kind: canonical(signed["record"]).decode(), "signature": signed["signature"], **extra}


def approval(signer):
    return signer.sign(signing.approval(ALICE, "act-1", "GraphMail___replyToMessage", "send", "h" * 64,
                                        {"itemId": "m1", "comment": "Hi"}))


def test_valid_signature_returns_the_fields_policy_matches():
    store, signer, verifier = setup()
    out = record_approval(event(approval(signer)), store, verifier)
    assert out == {"approved": True, "decision": "send", "tool": "GraphMail___replyToMessage",
                   "itemId": "m1", "comment": "Hi"}


def test_reused_nonce_or_bad_signature_is_refused():
    store, signer, verifier = setup()
    signed = approval(signer)
    assert record_approval(event(signed), store, verifier)["approved"] is True
    assert record_approval(event(signed), store, verifier) == {"approved": False, "reason": "replayed"}
    forged = signing.Signer(FakeKms(), KEY).sign(signed["record"])
    assert record_approval(event(forged), store, verifier)["approved"] is False
    tampered = {**event(approval(signer))}
    tampered["approval"] = tampered["approval"].replace('"send"', '"click"')
    assert record_approval(tampered, store, verifier)["approved"] is False


def test_decision_the_tool_does_not_accept_is_refused():  # no auto send, no send on a ticket
    store, signer, verifier = setup()
    for tool, valid, decision in (("GraphMail___replyToMessage", "send", "auto"),
                                  ("JiraIssues___createIssue", "click", "send")):
        # signing.approval() refuses these, so sign the doctored record directly
        record = {**signing.approval(ALICE, "act-2", tool, valid, "h" * 64, {"itemId": "x"}), "decision": decision}
        signed = signer.sign(record)
        assert record_approval(event(signed), store, verifier) == {"approved": False, "reason": "replayed"}


def test_watch_is_consumed_once():
    store, signer, verifier = setup()
    signed = signer.sign(signing.watch(ALICE, "w-1", "TANDEM-7", "cloud-1", {"approve": "31"}, "In Review",
                                       "00000000-0000-0000-0000-0000000da9a0", "dana@contoso.test"))
    store.put_watch(ALICE, signed)

    def decided(outcome="approve"):  # a fresh relay-signed decision each time: only the watch can stop a second one
        d = signer.sign(signing.watch_decision(ALICE, "w-1", "TANDEM-7", outcome, "00000000-0000-0000-0000-0000000da9a0"))
        return event(signed, decision=canonical(d["record"]).decode(), decision_signature=d["signature"])
    out = record_approval(decided(), store, verifier)
    assert out == {"approved": True, "decision": "watch", "tool": "watch", "itemId": "TANDEM-7", "transitionId": "31"}
    assert record_approval(decided(), store, verifier)["approved"] is False
