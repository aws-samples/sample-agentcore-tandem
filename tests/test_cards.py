# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
from tandem import cards
from tandem.state import WRITE_ACTIONS


def submits(card):
    return [a for a in cards.actions_of(card) if a["type"] in ("Action.Submit", "Action.ToggleVisibility")]


def test_start_card_actions():
    card = cards.start_card()
    assert [a["title"] for a in cards.actions_of(card)] == ["Draft a reply", "Find a time", "Jira ticket", "Document alerts",
                                                             "Settings"]
    assert all(a["data"]["tandem_action"] == "start" and "action_id" in a["data"] for a in submits(card))
def test_start_card_without_jira_has_no_jira_button():
    assert [a["title"] for a in cards.actions_of(cards.start_card(jira=False))] == ["Draft a reply", "Find a time", "Document alerts",
                                                                                  "Settings"]


def test_draft_card_has_five_actions_carrying_action_id():  # with Cancel
    card = cards.draft_reply_card("act-42", {"text": "Hi Bob", "subject": "Offsite"})
    actions = cards.actions_of(card)
    assert [a["title"] for a in actions] == ["Edit", "Save as draft", "Send", "Discard", "Cancel"]
    assert all(a["data"]["action_id"] == "act-42" and a["data"]["tandem_action"] for a in actions)
    assert card["content"]["version"] == "1.5"


def test_settings_card_offers_only_actions_that_stay_with_the_user():
    card = cards.settings_card({a: "ask" for a in WRITE_ACTIONS})
    toggles = [b["id"] for b in card["content"]["body"] if b["type"] == "Input.Toggle"]
    assert toggles == ["setting_save_draft", "setting_file_write", "setting_organize_email"]
    assert "always ask first, because they reach other people" in str(card)
    assert sorted(toggles) == sorted(f"setting_{a}" for a in WRITE_ACTIONS)
    assert any("Send email replies: always asks first" == b.get("text") for b in card["content"]["body"])


def test_ticket_status_card_lists_keys_and_statuses():
    issues = [{"key": "TANDEM-7", "fields": {"summary": "Fix login", "status": {"name": "In Review"}}},
              {"key": "TANDEM-9", "fields": {"summary": "Docs", "status": {"name": "To Do"}}}]
    facts = cards.ticket_list(issues, "https://contoso-test.atlassian.net")["content"]["body"][1]["facts"]
    assert [(f["title"], f["value"]) for f in facts] == [("TANDEM-7", "In Review - Fix login"), ("TANDEM-9", "To Do - Docs")]


def test_every_approval_card_offers_approve_decline_and_cancel():
    titles = [a["title"] for a in cards.actions_of(cards.approval_card("Invite", [("Title", "x")], "a1"))]
    assert titles == ["Approve", "Reject", "Cancel"]


def test_settings_card_lists_rules_with_remove_and_shows_admin_locks():
    settings = {a: "ask" for a in WRITE_ACTIONS} | {"save_draft": "allowed", "organize_email": "allowed"}
    card = cards.settings_card(settings, {"no_auto": ["organize_email"], "disabled": ["file_write", "post_teams"]})
    body = str(card["content"]["body"])
    removes = [a["data"]["rule"] for a in cards.actions_of(card) if a["data"]["tandem_action"] == "remove_rule"]
    assert removes == ["save_draft"]  # the locked organize_email rule is not offered
    assert "always asks first (set by your admin)" in body and "turned off by your admin" in body
    toggles = [b["id"] for b in card["content"]["body"] if b.get("type") == "Input.Toggle"]
    assert "setting_organize_email" not in toggles and "setting_file_write" not in toggles
    assert "Post Teams messages or cards: turned off by your admin" in body  # a lock shows even without a toggle


def test_failure_cards_offer_help_only_for_a_safe_link():
    cards.configure("javascript:alert(1)")
    assert "Get help" not in str(cards.failure_card("x", {}))
    cards.configure("mailto:help@contoso.test")
    assert "mailto:help@contoso.test" in str(cards.failure_card("x", {}))
    cards.configure("")
