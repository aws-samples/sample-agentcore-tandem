# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""AgentCore Gateway: the tool catalogue and the one MCP client wrapper.

Tool names are `<target>___<operationId>`. The model gets the R read tools only (plus the agent's
own propose_*, show_* and find_people tools); code-only reads, every write tool and
`Approvals___record_approval` are filtered out of its list, so only code paths call them. Every call carries the user's
Tandem API JWT and a policy session header, so Policy sees the user as principal and evaluates
temporal rules within that session.
"""
from __future__ import annotations
import json
from typing import Any, Callable

from tandem.config import ALLOWED_ACTIONS, POLICY_SESSION_HEADER

# target -> operation -> R (read, model and code), C (read, code only) or W (write, decide path only).
# tests/test_openapi.py checks the specs in gateway/openapi/ match this exactly. C operations take
# Graph's $-named query parameters, which Claude on Bedrock rejects as tool input names, so
# they never reach the model; the model finds people through propose.find_people.
CATALOGUE: dict[str, dict[str, str]] = {
    "GraphMail": {"listMessages": "C", "listConversationMessages": "C", "getMessage": "R",
                  "getMailboxSettings": "R", "createReplyDraft": "W", "replyToMessage": "W",
                  "sendApprovalMail": "W", "forwardMessage": "W", "moveMessage": "W", "updateMessage": "W"},
    # Code only: the model asks for times with propose.find_meeting_times; code calls Graph, converts the times to the
    # user's zone and shows the card (live demo: the model skipped the card and wrote wrong weekdays itself).
    "GraphCalendar": {"findMeetingTimes": "C", "getSchedule": "C", "createEvent": "W"},
    "GraphPeople": {"searchPeople": "C", "searchUsers": "C"},
    "GraphTeams": {"listChats": "R", "listChatMessages": "R", "listJoinedTeams": "R", "listChannels": "R",
                   "getChat": "C", "getChannel": "C",
                   "postChatMessage": "W", "postChannelMessage": "W"},
    "GraphSearch": {"searchQuery": "R"},
    "GraphFiles": {"getDriveItem": "R", "searchDrive": "R", "createUploadSession": "W"},
    "JiraIssues": {"getMyself": "R", "searchIssues": "R", "getIssue": "R", "getTransitions": "R",
                   "getCreateMeta": "R", "createIssue": "W", "addComment": "W", "transitionIssue": "W"},
}
APPROVAL_TOOL = "Approvals___record_approval"
# AgentCore managed connectors (no OpenAPI spec). Read only; present only where the stack adds them.
CONNECTORS: dict[str, dict[str, str]] = {"Web": {"WebSearch": "R"}}
WEB_SEARCH = "Web___WebSearch"


def _tools(*kinds: str) -> list[str]:
    every = {**CATALOGUE, **CONNECTORS}
    return sorted(f"{t}___{op}" for t, ops in every.items() for op, kind in ops.items() if kind in kinds)


READ_TOOLS = _tools("R", "C")  # every read; Policy P1 permits these
MODEL_READ_TOOLS = _tools("R")
CODE_READ_TOOLS = _tools("C")
WRITE_TOOLS = _tools("W")
MODEL_TOOL_FILTERS = {"allowed": list(MODEL_READ_TOOLS), "rejected": [*CODE_READ_TOOLS, *WRITE_TOOLS, APPROVAL_TOOL]}

REPLY, DRAFT, SEND_MAIL = "GraphMail___replyToMessage", "GraphMail___createReplyDraft", "GraphMail___sendApprovalMail"
TRANSITION, COMMENT = "JiraIssues___transitionIssue", "JiraIssues___addComment"

# Per write tool: the decisions Policy accepts and the input field Policy compares with the approval's
# itemId (policy/*.cedar holds the same names). Field names follow the curated OpenAPI specs.
WRITE_RULES: dict[str, dict[str, Any]] = {
    REPLY: {"decisions": ("send",), "item": "messageId", "comment": True},
    # forwarding is a send: always a click, bound to the message and the text (recipients: payload hash).
    "GraphMail___forwardMessage": {"decisions": ("send",), "item": "messageId", "comment": True},
    "GraphMail___moveMessage": {"decisions": ("click", "auto"), "item": "messageId"},
    "GraphMail___updateMessage": {"decisions": ("click", "auto"), "item": "messageId"},
    DRAFT: {"decisions": ("click", "auto"), "item": "messageId", "comment": True},
    SEND_MAIL: {"decisions": ("click",), "item": "message.subject"},
    # These reach other people (Graph emails every invitee; posts, tickets and comments are seen by others): a click,
    # never auto. The Approvals target refuses any other decision for them.
    "GraphCalendar___createEvent": {"decisions": ("click",), "item": "subject"},
    "GraphTeams___postChatMessage": {"decisions": ("click",), "item": "chatId"},
    "GraphTeams___postChannelMessage": {"decisions": ("click",), "item": "channelId"},
    "GraphFiles___createUploadSession": {"decisions": ("click", "auto"), "item": "path"},
    "JiraIssues___createIssue": {"decisions": ("click",), "item": "fields.summary"},
    COMMENT: {"decisions": ("click", "watch"), "item": "issueIdOrKey"},
    TRANSITION: {"decisions": ("click", "watch"), "item": "issueIdOrKey", "transition": True},
}
# approved actions Tandem runs itself, not through a Gateway tool. The approval still goes through
# Approvals___record_approval (signature and single-use nonce) before code runs it. Never automatic.
BROWSER_TASK = "Browser___runTask"
TASK_RULES: dict[str, dict[str, Any]] = {BROWSER_TASK: {"decisions": ("click",), "item": "recipe"}}
RULES = {**WRITE_RULES, **TASK_RULES}
# Pending action -> the user setting that lets it run without a card. email_approval has none:
# the Enable click is always needed.
SETTING = {"reply": "save_draft", "draft": "save_draft", "invite": "create_invite", "ticket": "jira_ticket",
           "comment": "jira_ticket", "teams_post": "post_teams", "file": "file_write", "organize": "organize_email"}
# Pending action -> the admin category that switches it off. Wider than SETTING: an admin can turn the Jira approval
# email off, but it never runs without a click, so it must not be in SETTING (auto_tool would offer it).
CATEGORY = {**SETTING, "email_approval": "jira_ticket"}


class GatewayError(Exception):
    pass


class PolicyDenied(GatewayError):
    """Policy refused the call; nothing was written."""


class ToolFailed(GatewayError):
    """The target answered with an error. For a write the result may be unknown."""


class ToolUnavailable(GatewayError):
    """The Gateway has no such tool (target not configured). Nothing was called, so nothing changed."""


class ConnectRequired(GatewayError):
    """The Jira target needs the user's Atlassian consent first."""

    def __init__(self, url: str):
        super().__init__("connect required")
        self.url = url


def _path(args: dict, dotted: str):
    value: Any = args
    for part in dotted.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def item_id(tool: str, args: dict) -> str:
    return str(_path(args, RULES[tool]["item"]) or "")


def approval_fields(tool: str, args: dict) -> dict:
    """What the Approvals target returns and Policy compares with the write's input."""
    rule = RULES[tool]
    fields = {"itemId": item_id(tool, args)}
    if rule.get("comment"):
        fields["comment"] = str(args.get("comment", ""))
    if rule.get("transition"):
        fields["transitionId"] = str(_path(args, "transition.id") or "")
    return fields


def click_tool(pending: dict, button: str) -> tuple[str, str] | None:
    """(tool, decision) a card button approves, or None when the button approves nothing."""
    action = pending["action"]
    if action == "reply":
        return {"send": (REPLY, "send"), "save_draft": (DRAFT, "click")}.get(button)
    if action == "email_approval":
        return (SEND_MAIL, "click") if button == "enable" else None
    if action == "forward":
        return (pending["tool"], "send") if button == "send" else None
    return (pending["tool"], "click") if button == "approve" else None


AUTO_FILE_FOLDER = "Tandem"  # the one OneDrive folder files are saved to without a click


def auto_tool(pending: dict) -> str | None:
    """The tool an Allowed setting may run without a card: only actions whose effect stays in the user's own mailbox
    or OneDrive. Never Send, never the approval email, never anything that reaches another person, and a file only
    into the Tandem folder (the model picks the folder, and another one might already be shared)."""
    if SETTING.get(pending["action"]) not in ALLOWED_ACTIONS:
        return None
    if pending["action"] == "file" and not str(pending["payload"].get("path", "")).startswith(AUTO_FILE_FOLDER + "/"):
        return None
    return DRAFT if pending["action"] == "reply" else pending["tool"]


def headers(user_jwt: str, policy_session: str, traceparent: str = "") -> dict[str, str]:
    if not policy_session:
        raise ValueError("a policy session id is required on every Gateway call")
    result = {POLICY_SESSION_HEADER: policy_session}
    if user_jwt:
        result["Authorization"] = f"Bearer {user_jwt}"
    if traceparent:
        result["traceparent"] = traceparent
    return result


def connect(settings, user_jwt: str, policy_session: str, traceparent: str = "", tool_filters=None,
            factory: Callable | None = None):
    """A Strands MCPClient for the Gateway URL. In sigv4 mode (fallback) requests are SigV4-signed."""
    if not settings.gateway_url.startswith("https://"):
        raise ValueError("TANDEM_GATEWAY_URL must be an https URL")
    if factory is None:
        from strands.tools.mcp import MCPClient as factory
    kwargs: dict[str, Any] = {"url": settings.gateway_url, "headers": headers(user_jwt, policy_session, traceparent)}
    if tool_filters is not None:
        kwargs["tool_filters"] = tool_filters
    if settings.identity_mode == "sigv4":
        kwargs["auth_provider"] = SigV4Auth(settings.region)
    return factory(**kwargs)


def model_client(settings, user_jwt: str, policy_session: str, traceparent: str = "", factory=None):
    """The model's Gateway tools: read operations only."""
    return connect(settings, user_jwt, policy_session, traceparent, MODEL_TOOL_FILTERS, factory)


class Caller:
    """Direct tool calls for code paths (decide, poll, card helpers). No model involved."""

    def __init__(self, client):
        self.client = client
        self.count = 0

    def call(self, name: str, args: dict) -> dict:
        self.count += 1
        try:
            result = self.client.call_tool_sync(f"tandem-{self.count}", name, args)
        except Exception as err:
            if "unknown tool" in str(err).lower():
                raise ToolUnavailable(name) from err
            raise
        data = _structured(result)
        url = data.get("authorizationUrl") if isinstance(data, dict) else None
        if isinstance(url, str) and url.startswith("https://"):
            raise ConnectRequired(url)
        if result.get("status") != "success" or result.get("isError"):
            text = _text(result)
            if "denied" in text.lower() or "not authorized" in text.lower():
                raise PolicyDenied(name)
            if "unknown tool" in text.lower():
                raise ToolUnavailable(name)
            raise ToolFailed(name)
        return data if isinstance(data, dict) else {"value": data}


def _text(result: dict) -> str:
    return " ".join(str(c.get("text", "")) for c in result.get("content", []) if isinstance(c, dict))


def _structured(result: dict):
    if isinstance(result.get("structuredContent"), dict):
        return result["structuredContent"]
    try:
        return json.loads(_text(result))
    except ValueError:
        return {}


class SigV4Auth:
    """httpx auth that signs Gateway requests with the runtime role (identity fallback only).
    ponytail: signs the body as sent; streamed bodies are not supported, which MCP over HTTP does not use."""

    def __new__(cls, region: str):
        import httpx

        class _Auth(httpx.Auth):
            requires_request_body = True

            def auth_flow(self, request):
                import boto3
                from botocore.auth import SigV4Auth as Signer
                from botocore.awsrequest import AWSRequest
                aws = AWSRequest(method=request.method, url=str(request.url), data=request.content,
                                 headers={k: v for k, v in request.headers.items() if k.lower() != "connection"})
                Signer(boto3.Session().get_credentials(), "bedrock-agentcore", region).add_auth(aws)
                request.headers.update(dict(aws.headers))
                yield request

        return _Auth()
