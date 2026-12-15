# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Per-user AgentCore Memory: chat history and preferences.

The actor id is the Entra `oid` of the Tandem API token that the Runtime JWT authorizer already
validated: never from the model, a tool argument or the payload.

Tandem writes the history itself instead of using the Strands session manager, which stored every
message (tool results included), replayed the whole day into the model and fed it all to preference
extraction (live demo, 2026-11-20: replayed answers, "already done" from an earlier chat). Now:
- only the user's words and Tandem's final answer (with a one-line summary of each card) are stored;
- the model gets the last HISTORY_MESSAGES of the current conversation, plus the top saved preferences;
- preferences are extracted from the user's own words only (Tandem's turns use extractionMode SKIP), so
  text from an email or a web page can't become a preference.
Short-term events expire after the Memory resource's eventExpiryDuration (infra/tandem_stack.py).
"""
from __future__ import annotations
import hashlib
import re
import time
from datetime import datetime, timezone

from tandem.tokens import claims

_ACTOR = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
PREFERENCES_NS = "/preferences/{actor}/"  # must match the strategy namespace in infra/tandem_stack.py
HISTORY_MESSAGES = 20  # last 10 turns go to the model
SHOW_MESSAGES = 40  # last 20 turns are shown again after a web page refresh
PREFERENCES_TOP_K, PREFERENCES_MIN_SCORE = 5, 0.3
MAX_TEXT = 4000
MAX_PAGES = 10  # ponytail: reads at most 1,000 events of one conversation; "New chat" starts a fresh one


def actor_from_token(user_jwt: str, tenant_id: str) -> str:
    if not tenant_id:
        raise ValueError("the tenant id is not configured")  # fail closed
    found = claims(user_jwt)
    oid = str(found.get("oid", ""))
    if not _ACTOR.match(oid):
        raise ValueError("token has no Entra object id")
    if found.get("tid") != tenant_id:
        raise ValueError("token is from another tenant")
    return oid


def session_key(conversation_id: str) -> str:
    """Teams conversation ids hold ':' and '@'; use a stable hash as the memory and runtime session id."""
    return hashlib.sha256(conversation_id.encode()).hexdigest()


def history_session(user_id: str, session: str) -> str:
    """The Memory session of one conversation. The 'history:' prefix keeps it apart from the sessions the
    Strands session manager wrote before (with tool results), which are never read again."""
    return session_key(f"history:{user_id}:{session}")


def namespaces(actor_id: str) -> list[str]:
    _check(actor_id)
    return [PREFERENCES_NS.format(actor=actor_id)]


def _check(actor_id: str) -> None:
    if not _ACTOR.match(actor_id):
        raise ValueError("actor id must be an Entra object id")


class History:
    """Chat history and preferences in AgentCore Memory. `client` is boto3 'bedrock-agentcore' (data plane)."""

    def __init__(self, client, memory_id: str, clock=time.time):
        self.client, self.memory_id, self.clock, self._last = client, memory_id, clock, 0.0

    def add(self, actor_id: str, session: str, role: str, text: str, extract: bool = True) -> None:
        _check(actor_id)
        if role not in ("USER", "ASSISTANT") or not text.strip():
            return
        stamp = max(self.clock(), self._last + 0.001)  # strictly increasing: a user turn and its answer keep order
        self._last = stamp
        params = {"memoryId": self.memory_id, "actorId": actor_id, "sessionId": session,
                  "eventTimestamp": datetime.fromtimestamp(stamp, timezone.utc),
                  "payload": [{"conversational": {"content": {"text": text[:MAX_TEXT]}, "role": role}}]}
        if not extract:
            params["extractionMode"] = "SKIP"
        self.client.create_event(**params)

    def recent(self, actor_id: str, session: str, limit: int) -> list[dict]:
        """The last `limit` user and assistant messages of one conversation, oldest first."""
        _check(actor_id)
        events, token = [], None
        for _ in range(MAX_PAGES):
            response = self.client.list_events(memoryId=self.memory_id, actorId=actor_id, sessionId=session,
                                               includePayloads=True, maxResults=100,
                                               **({"nextToken": token} if token else {}))
            events.extend(response.get("events", []))
            token = response.get("nextToken")
            if not token:
                break
        events.sort(key=lambda e: e["eventTimestamp"])
        found = []
        for event in events:
            for item in event.get("payload", []):
                turn = item.get("conversational") or {}
                text = (turn.get("content") or {}).get("text", "")
                if turn.get("role") in ("USER", "ASSISTANT") and text:
                    found.append({"role": turn["role"].lower(), "text": text})
        return found[-limit:]

    def preferences(self, actor_id: str, query: str) -> list[str]:
        (namespace,) = namespaces(actor_id)
        response = self.client.retrieve_memory_records(
            memoryId=self.memory_id, namespace=namespace,
            searchCriteria={"searchQuery": (query.strip() or "preferences")[:1000], "topK": PREFERENCES_TOP_K})
        return [r["content"]["text"][:500] for r in response.get("memoryRecordSummaries", [])
                if r.get("score", 0) >= PREFERENCES_MIN_SCORE and (r.get("content") or {}).get("text")]


def to_messages(history: list[dict]) -> list[dict]:
    """History as model messages. Bedrock needs a user message first and roles alternating."""
    messages: list[dict] = []
    for turn in history:
        if not messages and turn["role"] != "user":
            continue
        if messages and messages[-1]["role"] == turn["role"]:
            messages[-1]["content"][0]["text"] += "\n\n" + turn["text"]
        else:
            messages.append({"role": turn["role"], "content": [{"text": turn["text"]}]})
    if messages and messages[-1]["role"] == "user":  # an unanswered turn; the new message follows
        messages.pop()
    return messages
