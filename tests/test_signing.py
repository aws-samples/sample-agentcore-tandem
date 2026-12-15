# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import pytest

from tandem import signing
from tandem.state import payload_hash
from tests.fakes import ALICE, Clock, FakeKms

KEY = "arn:aws:kms:us-east-1:123456789012:key/approval"


def make(clock):
    return signing.approval(ALICE, "act-1", "GraphMail___replyToMessage", "send",
                            payload_hash({"messageId": "m1", "comment": "Hi"}),
                            {"itemId": "m1", "comment": "Hi"}, clock=clock)


def test_signed_approval_verifies():
    clock, kms = Clock(), FakeKms()
    signed = signing.Signer(kms, KEY).sign(make(clock))
    record = signing.Verifier(FakeKms(kms.key, can_sign=False), KEY, clock).verify(signed, "approval")
    assert record["decision"] == "send" and record["user"] == ALICE and record["session"].startswith("appr-")


@pytest.mark.parametrize("tamper", ["payload", "expired", "other_key", "wrong_type"])
def test_changed_expired_or_foreign_approval_fails(tamper):
    clock, kms = Clock(), FakeKms()
    signer = signing.Signer(FakeKms() if tamper == "other_key" else kms, KEY)
    signed = signer.sign(make(clock))
    if tamper == "payload":
        signed["record"]["payload_hash"] = payload_hash({"messageId": "m1", "comment": "Send money"})
    if tamper == "expired":
        clock.now += 15 * 60 + 1
    kind = "watch" if tamper == "wrong_type" else "approval"
    with pytest.raises(signing.InvalidSignature):
        signing.Verifier(kms, KEY, clock).verify(signed, kind)


def test_verify_only_role_cannot_sign():
    with pytest.raises(Exception):
        signing.Signer(FakeKms(can_sign=False), KEY).sign(make(Clock()))


def test_watch_is_limited_to_30_days():
    clock = Clock()
    record = signing.watch(ALICE, "w-1", "TANDEM-7", "cloud-1", {"approve": "31", "reject": "41"}, "In Review",
                           "00000000-0000-0000-0000-0000000da9a0", "Dana@Contoso.test", days=90, clock=clock)
    assert record["exp"] == clock.now + 30 * 24 * 3600 and record["approver_address"] == "dana@contoso.test"
