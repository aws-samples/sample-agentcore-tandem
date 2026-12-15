# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import json

import pytest

from tandem import config, gateway, propose
from tandem.state import Store
from tests.fakes import ALICE, FakeFiles, FakeGateway, FakeTable, mcp_result, user_jwt

SETTINGS = config.load(env={"TANDEM_TABLE_NAME": "tandem-state", "TANDEM_JIRA_CLOUD_ID": "cloud-1",
                            "TANDEM_APPROVER_DOMAIN": "contoso.test", "TANDEM_WEB_URL": "https://api.test/prod/web"})
DANA = "00000000-0000-0000-0000-0000000da9a0"


def request(server):
    reads = gateway.Caller(server.client(gateway.headers(user_jwt(), "conv-1")))
    req = propose.Request(user_id=ALICE, trace_id="t", store=Store(FakeTable()), settings=SETTINGS, reads=reads,
                          files=FakeFiles(), code_session="sbx-1")
    return req


CALLS = [
    (propose.propose_reply, {"message_id": "m1", "reply_text": "Thanks, Friday works."}, "reply"),
    (propose.propose_draft, {"message_id": "m1", "reply_text": "Draft only"}, "draft"),
    (propose.propose_invite, {"subject": "Offsite", "attendees": ["bob@contoso.test"], "start": "2026-11-18T10:00:00",
                              "end": "2026-11-18T10:30:00"}, "invite"),
    (propose.propose_ticket, {"project": "TANDEM", "issue_type": "Task", "summary": "Fix login",
                              "description": "Steps"}, "ticket"),
    (propose.propose_comment, {"ticket_key": "TANDEM-7", "comment": "Done"}, "comment"),
    (propose.propose_teams_post, {"text": "Standup moved", "chat_id": "19:chat"}, "teams_post"),
    (propose.propose_file, {"sandbox_path": "report.xlsx", "file_name": "Report.xlsx"}, "file"),
    (propose.propose_email_approval, {"ticket_key": "TANDEM-7", "approver": "dana@contoso.test"}, "email_approval"),
]


@pytest.mark.parametrize("fn,args,action", CALLS, ids=[c[2] for c in CALLS])
def test_propose_writes_nothing_and_returns_a_card_with_the_action_id(fn, args, action):
    server = FakeGateway({
        "GraphPeople___searchUsers": mcp_result({"value": [{"id": DANA, "mail": "dana@contoso.test"}]}),
        "JiraIssues___getIssue": mcp_result({"fields": {"status": {"name": "In Review"}}}),
        "JiraIssues___getTransitions": mcp_result({"transitions": [{"id": "31", "to": {"name": "Approved"}},
                                                                   {"id": "41", "to": {"name": "Rejected"}}]})})
    req = request(server)
    with propose.use(req):
        reply = fn(**args)
    assert "Do not say it was done" in reply and "do not say a card is waiting" in reply  # Allowed runs at once
    assert not set(server.names()) & {*gateway.WRITE_TOOLS, gateway.APPROVAL_TOOL}
    (pending,) = req.pending
    item = req.store.get_pending(ALICE, pending["action_id"])
    assert item["action"] == action and item["status"] == "pending"
    card_actions = req.cards[pending["card_index"]]["content"]["actions"]
    assert all(a["data"]["action_id"] == pending["action_id"] for a in card_actions if "data" in a)
    if action == "email_approval":  # the card states the one transition it approves
        assert item["payload"]["_watch"]["transitions"] == {"approve": "31", "reject": "41"}
        assert "once, without asking you again" in str(req.cards[0])
        body = item["payload"]["message"]["body"]["content"]  # a sign-in link, not "reply Approve"
        watch_id = item["payload"]["_watch"]["watch_id"]
        assert f"https://api.test/prod/web?approve={watch_id}&ticket=TANDEM-7&from={ALICE}" in body
        assert "Replies to this email are not read." in body and "Reply with" not in body


def test_email_approval_needs_the_approval_link_configured():
    req = request(FakeGateway())
    req.settings = config.load(env={"TANDEM_TABLE_NAME": "t", "TANDEM_APPROVER_DOMAIN": "contoso.test"})
    with propose.use(req), pytest.raises(ValueError, match="approval link"):
        propose.propose_email_approval(ticket_key="TANDEM-7", approver="dana@contoso.test")


def test_email_approval_refuses_an_approver_outside_the_company():
    req = request(FakeGateway())
    with propose.use(req), pytest.raises(ValueError):
        propose.propose_email_approval(ticket_key="TANDEM-7", approver="mallory@evil.test")


def test_find_people_searches_through_gateway_and_returns_names_and_addresses():
    server = FakeGateway({"GraphPeople___searchPeople": mcp_result({"value": [
        {"displayName": "Dana Ruiz", "scoredEmailAddresses": [{"address": "dana@contoso.test"}]},
        {"displayName": "Room 4", "scoredEmailAddresses": []}]})})
    req = request(server)
    with propose.use(req):
        found = json.loads(propose.find_people(name='Dana"'))
    assert found == [{"name": "Dana Ruiz", "email": "dana@contoso.test"}]
    (call,) = server.calls
    assert call["args"] == {"$search": '"Dana"', "$top": 10}
    assert call["session"] == "conv-1" and not req.pending
    with propose.use(req), pytest.raises(ValueError):
        propose.find_people(name='  "" ')


def test_ticket_without_jira_is_a_marked_preview(monkeypatch):  # live request: take Jira to the approval card
    from tandem import config as cfg
    from tests.fakes import TENANT
    store = Store(FakeTable())
    settings = cfg.load(env={"TANDEM_TABLE_NAME": "t", "TANDEM_TENANT_ID": TENANT})
    req = propose.Request(user_id=ALICE, trace_id="t-1", store=store, settings=settings)
    with propose.use(req):
        reply = propose.propose_ticket(project="TANDEM", issue_type="Bug", summary="Demo bug", description="Found")
    assert "preview" in reply and "no ticket will be created" in reply
    assert "won't create this ticket" in str(req.cards[0]) and "Approve" in str(req.cards[0])
    assert store.get_pending(ALICE, req.pending[0]["action_id"])["preview"] is True


def test_invite_uses_the_mailbox_time_zone_and_shows_it():  # times had no zone; the model chose it
    req = request(FakeGateway())
    req.time_zone = "India Standard Time"
    with propose.use(req):
        propose.propose_invite(subject="Plan", attendees=["bob@contoso.test"], start="2026-11-24T14:00:00",
                               end="2026-11-24T14:30:00")
    item = req.store.get_pending(ALICE, req.pending[0]["action_id"])
    assert item["payload"]["start"] == {"dateTime": "2026-11-24T14:00:00", "timeZone": "India Standard Time"}
    assert "Tue 24 Nov 2026, 14:00-14:30 (India Standard Time)" in json.dumps(req.cards[0])


def test_meeting_times_come_from_graph_through_code_in_the_users_zone():  # live: the model wrote wrong weekdays
    server = FakeGateway({"GraphCalendar___findMeetingTimes": mcp_result({"meetingTimeSuggestions": [
        {"meetingTimeSlot": {"start": {"dateTime": "2026-11-24T09:00:00.0000000", "timeZone": "UTC"},
                             "end": {"dateTime": "2026-11-24T09:30:00.0000000", "timeZone": "UTC"}}},
        {"meetingTimeSlot": {"start": {"dateTime": "2026-11-24T08:00:00.0000000", "timeZone": "UTC"},
                             "end": {"dateTime": "2026-11-24T08:30:00.0000000", "timeZone": "UTC"}}}]})})
    req = request(server)
    req.time_zone = "India Standard Time"
    with propose.use(req):
        reply = propose.find_meeting_times(subject="Planning", attendees=["Sarah@contoso.test"], minutes=30,
                                           from_date="2030-11-26", to_date="2030-11-26")  # future: not moved
    assert "Don't list the times" in reply
    (call,) = [c for c in server.calls if c["name"] == "GraphCalendar___findMeetingTimes"]
    window = call["args"]["timeConstraint"]["timeSlots"][0]
    assert window["start"] == {"dateTime": "2030-11-26T09:00:00", "timeZone": "India Standard Time"}
    assert call["args"]["attendees"][0]["emailAddress"]["address"] == "sarah@contoso.test"
    buttons = req.cards[0]["content"]["actions"]
    assert [b["title"] for b in buttons] == ["Tue 24 Nov 2026, 13:30-14:00", "Tue 24 Nov 2026, 14:30-15:00",
                                            "Widen the search"]  # sorted; fewer than three offers to widen
    assert buttons[0]["data"] == {"tandem_action": "pick_slot", "action_id": "", "start": "2026-11-24T13:30:00",
                                  "end": "2026-11-24T14:00:00", "subject": "Planning",
                                  "attendees": ["sarah@contoso.test"], "minutes": 30}
    assert "Times in India Standard Time" in json.dumps(req.cards[0])


def test_meeting_times_refuse_names_that_are_not_addresses():
    req = request(FakeGateway())
    with propose.use(req), pytest.raises(ValueError):
        propose.find_meeting_times(subject="Planning", attendees=["Sarah Chen"])
    assert req.cards == []


def test_the_model_cannot_find_or_show_times_itself():  # only through code (find_meeting_times)
    assert "GraphCalendar___findMeetingTimes" in gateway.MODEL_TOOL_FILTERS["rejected"]
    assert "GraphCalendar___getSchedule" in gateway.MODEL_TOOL_FILTERS["rejected"]
    assert "show_time_slots" not in {t.tool_name for t in propose.TOOLS}


def test_reply_and_draft_cards_show_the_real_thread_not_the_models_subject():
    server = FakeGateway({"GraphMail___getMessage": mcp_result({"subject": "Q4 budget", "from": {"emailAddress": {
        "name": "Maria Lopez", "address": "maria@contoso.test"}}})})
    req = request(server)
    with propose.use(req):
        propose.propose_reply(message_id="m1", reply_text="Thanks", subject="Lunch plans")
        propose.propose_draft(message_id="m1", reply_text="Thanks", subject="Lunch plans")
    shown = json.dumps(req.cards)
    assert "Q4 budget" in shown and "maria@contoso.test" in shown and "Lunch plans" not in shown


def test_teams_post_card_names_the_chat_read_in_code():  # the target was "Chat" only
    server = FakeGateway({"GraphTeams___getChat": mcp_result({"topic": "", "members": [
        {"displayName": "Dana"}, {"displayName": "Alice"}]})})
    req = request(server)
    with propose.use(req):
        propose.propose_teams_post(text="Standup moved", chat_id="19:chat")
    assert "Chat: Dana, Alice" in json.dumps(req.cards)
    assert "GraphTeams___getChat" in gateway.CODE_READ_TOOLS  # never offered to the model


def test_an_unreadable_target_is_shown_as_unknown_not_guessed():
    req = request(FakeGateway())  # every read fails
    with propose.use(req):
        propose.propose_teams_post(text="x", chat_id="19:chat")
        propose.propose_draft(message_id="m1", reply_text="x", subject="Model says this")
    shown = json.dumps(req.cards)
    assert "(could not be read)" in shown and "Model says this" not in shown



def graph_search(args):  # like Microsoft Graph and graph-search.yaml (maxItems 1): one entity type per request
    (request,) = args["requests"]
    if len(request["entityTypes"]) != 1:
        return mcp_result(text="400 BadRequest: entity types can't be combined", error=True)
    return mcp_result({"value": [{"hitsContainers": [{"hits": [
        {"summary": "QBR notes", "resource": {"name": "QBR.docx", "webUrl": "https://sp.test/QBR.docx"}}]}]}]})


def test_research_runs_at_most_ten_searches_and_skips_a_blocked_query():
    server = FakeGateway({"Web___WebSearch": mcp_result({"results": [
        {"title": "AWS news", "url": "https://aws.amazon.com/new", "snippet": "x" * 900}]}),
        "GraphSearch___searchQuery": graph_search})
    req = request(server)
    with propose.use(req):
        out = json.loads(propose.deep_research(question="What changed?", web_queries=[f"q{i}" for i in range(12)],
                                               workplace_queries=["QBR", "plan", "risks", "extra"]))
    names = [c["name"] for c in server.calls]
    assert names.count("Web___WebSearch") == 7 and names.count("GraphSearch___searchQuery") == 3  # budget: 10
    workplace = [s for s in out["searches"] if "workplace_query" in s]
    assert [(s["workplace_query"], s["type"]) for s in workplace] == [("QBR", "message"), ("QBR", "driveItem"),
                                                                       ("plan", "message")]
    assert all(s["results"] != "failed" for s in workplace)  # they all failed before
    first = out["searches"][0]["results"][0]
    assert first["link"] == "https://aws.amazon.com/new" and len(first["summary"]) == 300  # trimmed for cost
    assert out["searches"][-1]["results"][0]["link"] == "https://sp.test/QBR.docx"
    assert not set(names) & set(gateway.WRITE_TOOLS)  # research only reads



def test_forward_shows_the_real_thread_and_recipients_and_needs_send():
    server = FakeGateway({"GraphMail___getMessage": mcp_result({"subject": "Q4 budget", "from": {"emailAddress": {
        "address": "maria@contoso.test"}}})})
    req = request(server)
    with propose.use(req):
        propose.propose_forward(message_id="m1", to=["Raj@contoso.test"], comment="FYI")
    (pending,) = req.pending
    item = req.store.get_pending(ALICE, pending["action_id"])
    assert item["payload"]["toRecipients"] == [{"emailAddress": {"address": "raj@contoso.test"}}]
    assert gateway.click_tool(item, "send") == ("GraphMail___forwardMessage", "send")
    assert gateway.click_tool(item, "approve") is None and gateway.auto_tool(item) is None  # never automatic
    assert "Q4 budget" in json.dumps(req.cards) and "raj@contoso.test" in json.dumps(req.cards)
    with propose.use(req), pytest.raises(ValueError):
        propose.propose_forward(message_id="m1", to=["Raj Patel"])


def test_organize_moves_flags_and_categorizes_but_never_deletes():
    req = request(FakeGateway())
    with propose.use(req):
        propose.propose_organize(message_id="m1", folder="Archive")
        propose.propose_organize(message_id="m2", flag="flagged", categories=["Red category"])
        with pytest.raises(ValueError):
            propose.propose_organize(message_id="m3", folder="Deleted Items")
    move, update = (req.store.get_pending(ALICE, p["action_id"]) for p in req.pending)
    assert move["tool"] == "GraphMail___moveMessage" and move["payload"]["destinationId"] == "archive"
    assert update["payload"] == {"messageId": "m2", "flag": {"flagStatus": "flagged"}, "categories": ["Red category"]}
    assert gateway.auto_tool(update) == "GraphMail___updateMessage"  # can be Allowed in Settings


def test_replying_to_or_forwarding_a_draft_is_refused_before_any_card():
    server = FakeGateway({"GraphMail___getMessage": mcp_result({"subject": "RE: Plan", "isDraft": True})})
    req = request(server)
    with propose.use(req):
        for call in (lambda: propose.propose_reply(message_id="d1", reply_text="Thanks"),
                     lambda: propose.propose_draft(message_id="d1", reply_text="Thanks"),
                     lambda: propose.propose_forward(message_id="d1", to=["bob@contoso.test"])):
            with pytest.raises(ValueError, match="draft"):
                call()
        propose.propose_organize(message_id="d1", flag="flagged")  # organizing a draft is fine
    assert len(req.cards) == 1


def test_find_teams_chat_reads_members_in_code():  # seen live: listChats has no member names
    chats = {"c1": {"chatType": "group", "topic": "QBR prep", "members": [{"displayName": "Raj Patel", "email": "raj@x.test"},
                                                                           {"displayName": "Sarah", "email": "s@x.test"}]},
             "c2": {"chatType": "oneOnOne", "members": [{"displayName": "Raj Patel", "email": "raj@x.test"}]},
             "c3": {"chatType": "oneOnOne", "members": [{"displayName": "Maria", "email": "m@x.test"}]}}
    server = FakeGateway({"GraphTeams___listChats": mcp_result({"value": [{"id": c} for c in chats]}),
                          "GraphTeams___getChat": lambda args: mcp_result(chats[args["chatId"]])})
    with propose.use(request(server)):
        found = json.loads(propose.find_teams_chat(person="raj"))
    assert [c["chat_id"] for c in found] == ["c2", "c1"]  # one-on-one first, Maria's chat not listed
    assert "GraphTeams___getChat" in gateway.CODE_READ_TOOLS


def test_a_file_goes_to_the_tandem_folder_unless_the_user_names_one():  # auto saves go there only
    for folder, path in (("", "Tandem/Report.xlsx"), ("Reports/2026", "Reports/2026/Report.xlsx")):
        req = request(FakeGateway())
        with propose.use(req):
            propose.propose_file(sandbox_path="report.xlsx", file_name="Report.xlsx", folder=folder)
        (pending,) = req.pending
        assert req.store.get_pending(ALICE, pending["action_id"])["payload"]["path"] == path


def test_no_research_tool_when_web_search_is_off():
    on = config.load(env={"TANDEM_TABLE_NAME": "t", "TANDEM_WEB_SEARCH": "on"})
    off = config.load(env={"TANDEM_TABLE_NAME": "t", "TANDEM_WEB_SEARCH": "off"})
    assert propose.deep_research in propose.tools_for(on) and propose.deep_research not in propose.tools_for(off)
