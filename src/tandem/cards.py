# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Adaptive Card 1.5 builders. Every action's data carries `tandem_action` and `action_id`
so the relay and agent can route it; `action_id` is empty when no pending action is involved.

Cards hold only what the user is about to see; they are never logged.
"""

from __future__ import annotations

from tandem.state import ALLOWED, WRITE_ACTIONS, WRITE_CATEGORIES

ACTION_LABELS = {
    "save_draft": "Save email drafts (never sends them)",
    "create_invite": "Create meeting invites",
    "post_teams": "Post Teams messages or cards",
    "jira_ticket": "Create or update Jira tickets",
    "file_write": "Save Word, Excel or PowerPoint files to the Tandem folder in your OneDrive",
    "organize_email": "Move, flag or categorize email",
}


SUPPORT = {"url": ""}  # set once at startup from settings (https: or mailto: only, never from the model)


def configure(support_url: str = "") -> None:
    SUPPORT["url"] = support_url if support_url.startswith(("https://", "mailto:")) else ""


def _help(actions: list[dict] | None = None) -> list[dict] | None:
    """Adds a Get help link to a failure card when a support contact is configured."""
    extra = [open_url("Get help", SUPPORT["url"])] if SUPPORT["url"] else []
    return (actions or []) + extra or None


def card(body: list[dict], actions: list[dict] | None = None) -> dict:
    content = {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
               "version": "1.5", "body": body}
    if actions:
        content["actions"] = actions
    return {"contentType": "application/vnd.microsoft.card.adaptive", "content": content}


def text(value: str, **style) -> dict:
    return {"type": "TextBlock", "text": value, "wrap": True, **style}


def submit(title: str, tandem_action: str, action_id: str = "", **data) -> dict:
    return {"type": "Action.Submit", "title": title, "data": {"tandem_action": tandem_action, "action_id": action_id, **data}}


def open_url(title: str, url: str) -> dict:
    return {"type": "Action.OpenUrl", "title": title, "url": url}


def facts(pairs: list[tuple[str, str]]) -> dict:
    return {"type": "FactSet", "facts": [{"title": k, "value": v} for k, v in pairs if v]}


CHOICE_ACTIONS = ("pick_slot", "pick_person", "pick_thread")


def summary(c: dict) -> str:
    """One line for a card in the chat history: its text and facts, and the choices it offered (no ids)."""
    content = c.get("content", {})
    parts = [b["text"][:200] for b in content.get("body", [])
             if b.get("type") == "TextBlock" and b.get("isVisible", True) and b.get("text")][:3]
    for block in content.get("body", []):
        if block.get("type") == "FactSet":
            parts += [f"{f['title']}: {str(f['value'])[:120]}" for f in block.get("facts", [])][:6]
    choices = [a["title"] for a in content.get("actions", [])
               if (a.get("data") or {}).get("tandem_action") in CHOICE_ACTIONS]
    if choices:
        parts.append("Options: " + ", ".join(choices[:8]))
    return ("[Card] " + " | ".join(parts)) if parts else ""


def actions_of(c: dict) -> list[dict]:
    """All actions on a card, including those nested in ShowCard."""
    found = []
    for action in c["content"].get("actions", []):
        found.append(action)
        if action.get("type") == "Action.ShowCard":
            found.extend(action["card"].get("actions", []))
    return found


# ---- start and help ----
def start_card(jira: bool = True) -> dict:
    actions = [submit("Draft a reply", "start", choice="draft_reply"),
               submit("Find a time", "start", choice="find_time"),
               submit("Jira ticket", "start", choice="jira"),
               submit("Document alerts", "start", choice="cms_alerts"),
               submit("Settings", "start", choice="settings")]
    if not jira:  # no Jira target in this deployment
        actions = [a for a in actions if a["data"].get("choice") != "jira"]
    return card([text("Hi, I'm Tandem. What would you like to do?", weight="Bolder")], actions)


# ---- email ----
def thread_picker(messages: list[dict]) -> dict:
    body = [text("Pick an email thread to reply to:", weight="Bolder")]
    actions, seen = [], set()
    for m in messages:
        if m.get("conversationId") in seen or len(actions) == 10:
            continue
        seen.add(m.get("conversationId"))
        sender = m.get("from", {}).get("emailAddress", {}).get("name", "")
        actions.append(submit(f"{m.get('subject') or '(no subject)'} - {sender}"[:80], "pick_thread",
                              conversation_id=m.get("conversationId", ""), message_id=m.get("id", "")))
    if not actions:
        body.append(text("No recent threads found in your inbox."))
    return card(body, actions)


def draft_reply_card(action_id: str, view: dict) -> dict:
    body = [text("Draft reply", weight="Bolder", size="Medium"),
            text(view.get("subject", ""), isSubtle=True),
            {"type": "TextBlock", "id": "draft_view", "text": view["text"], "wrap": True},
            {"type": "Input.Text", "id": "body", "isMultiline": True, "value": view["text"],
             "isVisible": False, "label": "Edit your reply"}]
    if view.get("sources"):
        body.append(text("Context used: " + "; ".join(view["sources"]), isSubtle=True, size="Small"))
    if view.get("note"):
        body.append(text(view["note"], isSubtle=True, size="Small"))
    return card(body, [
        {"type": "Action.ToggleVisibility", "title": "Edit", "targetElements": ["draft_view", "body"],
         "data": {"tandem_action": "edit", "action_id": action_id}},
        submit("Save as draft", "decide", action_id, decision="save_draft"),
        submit("Send", "decide", action_id, decision="send"),
        submit("Discard", "decide", action_id, decision="discard"),
        submit("Cancel", "decide", action_id, decision="cancel"),
    ])


def forward_card(action_id: str, view: dict) -> dict:
    """forwarding sends email, so it always needs the Send click (never Allowed)."""
    return card([text("Forward email", weight="Bolder", size="Medium"),
                 facts([("Subject", view["subject"]), ("From", view["sender"]), ("To", ", ".join(view["to"])),
                        ("Message", view["comment"])]),
                 text("Nothing is sent until you press Send.", isSubtle=True, size="Small")],
                [submit("Send", "decide", action_id, decision="send"),
                 submit("Discard", "decide", action_id, decision="discard"),
                 submit("Cancel", "decide", action_id, decision="cancel")])


# ---- scheduling ----
def people_choice(name: str, candidates: list[dict]) -> dict:
    return card([text(f"Which '{name}' do you mean?", weight="Bolder")],
                [submit(f"{c['name']} ({c['email']})"[:80], "pick_person", name=name, email=c["email"])
                 for c in candidates[:8]])


def time_slots(slots: list[dict], meeting: dict, widen: bool, zone: str = "") -> dict:
    """`meeting` ({"subject", "attendees", "minutes"}) rides on each button, so a pick builds the invite in code."""
    attendees = meeting.get("attendees", [])
    body = [text("Times that work for everyone:" if slots else "No common free time found.", weight="Bolder"),
            text(f"{meeting.get('subject', 'Meeting')} with " + (", ".join(attendees) or "just you"), isSubtle=True)]
    if zone and slots:
        body.append(text(f"Times in {zone}", isSubtle=True, size="Small"))
    actions = [submit(s["label"], "pick_slot", start=s["start"], end=s["end"], **meeting) for s in slots[:5]]
    if widen:
        body.append(text("I found fewer than three options. Want me to look further ahead?"))
        actions.append(submit("Widen the search", "widen", **meeting))
    return card(body, actions)


# ---- approvals for each write ----
def approval_card(title: str, pairs: list[tuple[str, str]], action_id: str, note: str = "") -> dict:
    body = [text(title, weight="Bolder", size="Medium"), facts(pairs)]
    if note:
        body.append(text(note, color="Warning", weight="Bolder"))
    body.append(text("Nothing happens until you approve.", isSubtle=True, size="Small"))
    return card(body,
                [submit("Approve", "decide", action_id, decision="approve"),
                 submit("Reject", "decide", action_id, decision="reject"),
                 submit("Cancel", "decide", action_id, decision="cancel")])


# ---- Jira ----
def ticket_list(issues: list[dict], site_url: str = "") -> dict:
    body = [text("Your Jira tickets", weight="Bolder")]
    pairs = [(i.get("key", "?"), f"{i.get('fields', {}).get('status', {}).get('name', '?')} - " +
                                 f"{i.get('fields', {}).get('summary', '')}") for i in issues]
    body.append(facts(pairs) if pairs else text("You have no open tickets."))
    actions = [submit("Raise a new ticket", "ask", text="I want to raise a new Jira ticket.")]
    if site_url.startswith("https://"):
        actions.append(open_url("Open Jira", site_url))
    return card(body, actions)


def email_approval_card(action_id: str, view: dict) -> dict:
    """the Enable click is the approval for that one transition (decision Q3)."""
    promise = (f"{view['approver']} gets a link. When they sign in and approve, Tandem moves {view['ticket']} to "
               f"{view['approve_status']} once, without asking you again (Reject moves it to "
               f"{view['reject_status']}). Replies to the email are not read. Expires {view['expires']}.")
    return card([text("Email approval", weight="Bolder", size="Medium"),
                 facts([("Ticket", view["ticket"]), ("Now", view["from_status"]), ("Approver", view["approver"]),
                        ("Email", view["text"])]),
                 text(promise, wrap=True)],
                [submit("Enable", "decide", action_id, decision="enable"),
                 submit("Cancel", "decide", action_id, decision="reject")])


# ---- settings ----
def settings_card(settings: dict[str, str], admin: dict | None = None) -> dict:
    """the employee's rules, with a Remove button each; actions the admin locked are shown, not
    offered."""
    admin = admin or {}
    locked = {**{a: "turned off by your admin" for a in admin.get("disabled", [])},
              **{a: "always asks first (set by your admin)" for a in admin.get("no_auto", [])
                 if a not in admin.get("disabled", [])}}
    body = [text("Settings: which actions need your approval?", weight="Bolder"),
            text("On = Allowed without asking. Off = Ask me first.", isSubtle=True),
            text("Send email replies: always asks first", isSubtle=True),
            text("Meeting invites, Teams posts and Jira tickets: always ask first, because they reach other people",
                 isSubtle=True, wrap=True)]
    for action in WRITE_CATEGORIES:
        if action in locked:
            body.append(text(f"{ACTION_LABELS[action]}: {locked[action]}", isSubtle=True))
            continue
        if action not in WRITE_ACTIONS:
            continue  # always asks: said above
        body.append({"type": "Input.Toggle", "id": f"setting_{action}", "title": ACTION_LABELS[action],
                     "label": ACTION_LABELS[action], "value": "true" if settings.get(action) == ALLOWED else "false",
                     "valueOn": "true", "valueOff": "false"})
    rules = [a for a in WRITE_ACTIONS if settings.get(a) == ALLOWED and a not in locked]
    body.append(text("Your rules", weight="Bolder", spacing="Medium"))
    body.append(text("; ".join(f"{ACTION_LABELS[a]}: runs without asking" for a in rules) if rules
                     else "No rules: every action asks first.", isSubtle=not rules))
    actions = [submit("Save settings", "save_settings")]
    actions += [submit(f"Remove: {ACTION_LABELS[a]}"[:60], "remove_rule", rule=a) for a in rules]
    return card(body, actions)


# ---- results, sign-in, denials, failures ----
def result_card(summary: str, link: str = "") -> dict:
    return card([text(summary)], [open_url("Open", link)] if link.startswith("https://") else None)


def sign_in_card(url: str) -> dict:
    """one Tandem sign-in card; the callback continues the request afterwards."""
    return card([text("Please sign in with your work account so I can act as you.", weight="Bolder"),
                 text("I'll carry on with your request once you're signed in.", isSubtle=True)],
                [open_url("Sign in", url)])


def connect_jira_card(url: str) -> dict:
    """first Jira use."""
    return card([text("Connect Jira so I can raise and track tickets as you.", weight="Bolder")],
                [open_url("Connect Jira", url)])


def denied_card(what: str) -> dict:
    """Policy refused a write; nothing was changed."""
    return card([text(f"{what} was blocked by policy.", weight="Bolder"),
                 text("Nothing was sent or changed. Ask me again if you still want it.")], _help())


def unknown_result_card(what: str, where: str) -> dict:
    """A write that may or may not have happened. No automatic retry."""
    return card([text(f"I couldn't confirm whether {what} went through.", weight="Bolder"),
                 text(f"The result is unknown: it may have worked. Check {where} first, " +
                      "and ask me again only if it isn't there.")], _help())


def unavailable_card(what: str) -> dict:
    """The tool is not set up in this deployment (for example Jira). Nothing was sent or changed."""
    return card([text(f"Approved, but I can't create {what} yet: that system isn't connected.", weight="Bolder"),
                 text("Nothing was sent or changed.")], _help())


def not_done_card(what: str) -> dict:
    """The approved action could not start. Nothing was sent or changed, and the same card button works again."""
    return card([text(f"I couldn't send {what} just now.", weight="Bolder"),
                 text("Nothing was sent or changed. Press the button on the card again, or ask me later.")], _help())


def failure_card(what: str, retry_data: dict) -> dict:
    return card([text(f"Sorry, {what} failed.", weight="Bolder"), text("You can try again.")],
                _help([{"type": "Action.Submit", "title": "Retry", "data": {"action_id": "", **retry_data}}]))


def cancelled_card(cancelled: list[str], running: list[str]) -> dict:
    """what the cancel stopped and what had already started (a started write is reported, never hidden)."""
    body = [text("Cancelled." if cancelled or not running else "Nothing left to cancel.", weight="Bolder")]
    body.append(text(("Stopped before anything was sent: " + "; ".join(cancelled)) if cancelled
                     else "There were no open approvals."))
    if running:
        body.append(text("Already started, so it may still finish: " + "; ".join(running)
                         + ". Check the result before asking again.", color="Warning"))
    return card(body)


# ---- CMS document alerts ----
def _doc_name(rule: dict) -> str:
    return f"{rule['kind']} {rule['display_id']}"


def cms_alert_card(rule: dict, what: str) -> dict:
    """The notice: which document, what changed, a link to the Medicare Coverage Database page."""
    body = [text(f"CMS update: {_doc_name(rule)}", weight="Bolder"), text(rule.get("title", "")), text(what)]
    actions = [open_url("Open in the MCD", rule["url"])] if rule.get("url", "").startswith("https://") else []
    actions += [submit("Pause alert", "cms_pause", doc=rule["display_id"]),
                submit("Remove alert", "cms_remove", doc=rule["display_id"])]
    return card(body, actions)


def cms_rules_card(rules: list[dict], note: str = "") -> dict:
    """rules can be viewed, paused and removed (card clicks only)."""
    body = [text("Your document alerts", weight="Bolder")]
    if note:
        body.append(text(note))
    if not rules:
        body.append(text("You have no alerts. Say, for example, \"watch LCD L34425\", \"watch article A52451\" "
                         "or \"watch NCD 100.3\". I check CMS every hour.", isSubtle=True))
        return card(body)
    for rule in rules:  # one row of buttons per rule: Teams shows at most 6 card-level actions
        state = "paused" if rule["status"] == "paused" else "on"
        body.append(text(f"{_doc_name(rule)} ({state}): {rule.get('title', '')}", spacing="Medium"))
        flip = ("Resume", "cms_resume") if state == "paused" else ("Pause", "cms_pause")
        body.append({"type": "ActionSet", "actions": [submit(flip[0], flip[1], doc=rule["display_id"]),
                                                      submit("Remove", "cms_remove", doc=rule["display_id"])]})
    return card(body)
