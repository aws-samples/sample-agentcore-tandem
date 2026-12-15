# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import pytest

from tandem.state import ALLOWED, ASK, WRITE_ACTIONS, WRITE_CATEGORIES, ActionUnavailable, Store, payload_hash
from tests.fakes import ALICE, BOB, Clock, FakeTable


def signed_watch(user=ALICE, ticket="TANDEM-7", exp=None):
    return {"record": {"type": "watch", "user": user, "watch_id": "w-1", "ticket_key": ticket,
                       "exp": exp or 1_800_000_000 + 40 * 24 * 3600}, "signature": "sig"}


def test_new_user_gets_ask_first_and_only_actions_that_stay_with_them_can_be_allowed():
    store = Store(FakeTable())
    settings = store.get_settings(ALICE)
    assert set(settings) == {"save_draft", "file_write", "organize_email"}
    for reaches_others in ("create_invite", "post_teams", "jira_ticket"):
        with pytest.raises(ValueError):
            store.set_setting(ALICE, reaches_others, ALLOWED)
    assert set(settings.values()) == {ASK}
    with pytest.raises(ValueError):
        store.set_setting(ALICE, "send_reply", ALLOWED)
    assert not store.is_allowed(ALICE, "send_reply")
    store.set_setting(ALICE, "save_draft", ALLOWED)
    assert store.is_allowed(ALICE, "save_draft") and not store.is_allowed(BOB, "save_draft")
    assert len(WRITE_ACTIONS) == 3 and len(WRITE_CATEGORIES) == 6


def test_pending_action_is_single_use_and_expires():
    clock = Clock()
    store = Store(FakeTable(), clock=clock)
    payload = {"messageId": "m1", "comment": "Hi"}
    first = store.create_pending(ALICE, "reply", payload)
    assert first["payload_hash"] == payload_hash(payload)
    assert store.claim_pending(ALICE, first["action_id"])["status"] == "running"
    with pytest.raises(ActionUnavailable) as used:
        store.claim_pending(ALICE, first["action_id"])
    assert used.value.reason == "already_used"
    second = store.create_pending(ALICE, "reply", payload)
    clock.now += 15 * 60 + 1
    with pytest.raises(ActionUnavailable) as expired:
        store.claim_pending(ALICE, second["action_id"])
    assert expired.value.reason == "expired"
    assert store.get_pending(ALICE, second["action_id"])["status"] == "expired"
    with pytest.raises(ActionUnavailable):  # another user's id does not resolve
        store.claim_pending(BOB, first["action_id"])


def test_nonce_cannot_be_stored_twice():
    store = Store(FakeTable())
    assert store.use_nonce("n-1", 1_800_000_900)
    assert not store.use_nonce("n-1", 1_800_000_900)
    assert store.use_nonce("n-2", 1_800_000_900)


def test_watch_expires_after_30_days_and_is_consumed_once():
    clock = Clock()
    store = Store(FakeTable(), clock=clock)
    item = store.put_watch(ALICE, signed_watch())
    assert item["ttl"] == clock.now + 30 * 24 * 3600  # capped even though the record asked for 40 days
    assert not store.consume_watch(ALICE, "TANDEM-7", "w-other")
    assert store.consume_watch(ALICE, "TANDEM-7", "w-1")
    assert not store.consume_watch(ALICE, "TANDEM-7", "w-1")
    assert store.get_watch(ALICE, "TANDEM-7")["status"] == "consumed"
    assert store.reactivate_watch(ALICE, "TANDEM-7", "w-1")
    clock.now += 30 * 24 * 3600 + 1
    assert store.get_watch(ALICE, "TANDEM-7") is None  # expired, even before TTL deletion


def test_sign_in_binding_expires_after_10_minutes():
    clock = Clock()
    store = Store(FakeTable(), clock=clock)
    store.put_auth("urn:session:1", ALICE, "tandem-microsoft", {"type": "message", "text": "hi"})
    assert store.get_auth("urn:session:1")["user_id"] == ALICE
    clock.now += 10 * 60 + 1
    assert store.get_auth("urn:session:1") is None


def test_profile_keeps_one_policy_session_per_day():  # conversation session
    clock = Clock()
    store = Store(FakeTable(), clock=clock)
    first = store.put_profile(ALICE, "https://smba.trafficmanager.net/amer/", "a:conv-1")
    assert store.put_profile(ALICE, "https://smba.trafficmanager.net/amer/", "a:conv-1")["policy_session"] \
        == first["policy_session"]
    clock.now += 24 * 3600
    assert store.put_profile(ALICE, "https://smba.trafficmanager.net/amer/", "a:conv-1")["policy_session"] \
        != first["policy_session"]
