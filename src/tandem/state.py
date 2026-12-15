# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Tandem state in the one `tandem-state` DynamoDB table.

| pk            | sk                 | item                                                     | TTL                    |
|---------------|--------------------|----------------------------------------------------------|------------------------|
| USER#<oid>    | PROFILE            | conversation reference, conversation policy session id   | none                   |
| USER#<oid>    | WEBPROFILE         | the web chat's current conversation id (Memory session)  | none                   |
| USER#<oid>    | SETTINGS           | each action: ask or allowed                                | none                   |
| USER#<oid>    | PENDING#<actionId> | exact write payload, its hash, status (single use)       | 15 minutes plus 7 days |
| USER#<oid>    | RULE#<ruleId>      | alert rule (later sprint; stored only)                   | none                   |
| USER#<oid>    | WATCH#<ticket>     | relay-signed watch, status active/consumed/closed        | at most 30 days        |
| USER#<oid>    | CMSRULE#<docId>    | document alert rule: baseline version, on/paused   | none                   |
| USER#<oid>    | ALERT#<time>#<id>  | alert notice for the web chat, shown once                | 30 days                |
| NONCE#<nonce> | -                  | approval nonce already used                              | 1 day                  |
| AUTH#<hash>   | -                  | sign-in binding: user, provider, original request        | 10 minutes             |

Active watches also carry `watch_index`, the key of the sparse index `active-watches`, so the
scheduled job finds them without a scan. `ttl` is the DynamoDB TTL attribute; code also checks
expiry itself because TTL deletion can lag.
"""
from __future__ import annotations
import hashlib
import json
import time
import uuid
from datetime import datetime, timezone
from decimal import Decimal

from botocore.exceptions import ClientError

from tandem.config import ALLOWED_ACTIONS, WRITE_CATEGORIES  # noqa: F401 (WRITE_CATEGORIES re-exported)

# User settings exist only for these actions (see config); admins can lock any of WRITE_CATEGORIES.
WRITE_ACTIONS = ALLOWED_ACTIONS
ASK, ALLOWED = "ask", "allowed"
PENDING_SECONDS = 15 * 60
PENDING_KEEP_SECONDS = 7 * 24 * 3600
WATCH_MAX_SECONDS = 30 * 24 * 3600
NONCE_SECONDS = 24 * 3600
AUTH_SECONDS = 10 * 60
WEB_RESULT_SECONDS = 3600  # web chat answers are kept one hour
# The sparse index keeps its first name; only active CMS alert rules are in it now.
WATCH_INDEX, WATCH_INDEX_KEY = "active-watches", "watch_index"
CMS_ACTIVE = "CMS"  # alert rules share the sparse index under their own key value
ALERT_SECONDS = 30 * 24 * 3600


class ActionUnavailable(Exception):
    """The pending action is missing, already used, or expired."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def canonical(value) -> bytes:
    """One byte form per JSON value, so the relay, agent and Approvals target hash the same thing."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def payload_hash(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _user(user_id: str) -> str:
    return f"USER#{user_id}"


def _plain(value):
    """DynamoDB returns numbers as Decimal; turn them back into int or float."""
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def _conditional(err: ClientError) -> bool:
    return err.response["Error"]["Code"] == "ConditionalCheckFailedException"


class Store:
    def __init__(self, table, clock=time.time):
        self.table = table
        self.clock = clock

    def _now(self) -> int:
        return int(self.clock())

    def _get(self, pk: str, sk: str) -> dict | None:
        item = self.table.get_item(Key={"pk": pk, "sk": sk}).get("Item")
        return _plain(item) if item else None

    def _move(self, pk: str, sk: str, status: str, expect: str, extra: str = "", values: dict | None = None) -> bool:
        """Conditional status change; False when the item is not in `expect`."""
        try:
            self.table.update_item(
                Key={"pk": pk, "sk": sk}, UpdateExpression=f"SET #s = :new{extra}",
                ConditionExpression="#s = :expect" + (" AND watch_id = :w" if values and ":w" in values else ""),
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":new": status, ":expect": expect, **(values or {})})
        except ClientError as err:
            if not _conditional(err):
                raise
            return False
        return True

    # ---- profile: conversation reference and conversation policy session ----
    def put_profile(self, user_id: str, service_url: str, conversation_id: str) -> dict:
        """One conversation policy session per user per UTC day."""
        today = datetime.fromtimestamp(self._now(), timezone.utc).date().isoformat()
        current = self._get(_user(user_id), "PROFILE") or {}
        session = current.get("policy_session") if current.get("policy_session_date") == today else None
        item = {"pk": _user(user_id), "sk": "PROFILE", "service_url": service_url, "conversation_id": conversation_id,
                "policy_session": session or f"conv-{uuid.uuid4().hex}", "policy_session_date": today}
        self.table.put_item(Item=item)
        return item

    def get_profile(self, user_id: str) -> dict | None:
        return self._get(_user(user_id), "PROFILE")

    # ---- web chat ----
    def web_profile(self, user_id: str) -> dict:
        """The web chat's current conversation (its Memory session). It lasts until the user starts a new chat, so a
        page refresh shows the same conversation. Never touches the Teams PROFILE (proactive cards use it)."""
        current = self._get(_user(user_id), "WEBPROFILE") or {}
        return current if current.get("policy_session") else self.new_web_conversation(user_id)

    def new_web_conversation(self, user_id: str) -> dict:
        item = {"pk": _user(user_id), "sk": "WEBPROFILE", "policy_session": f"conv-{uuid.uuid4().hex}",
                "started": self._now()}
        self.table.put_item(Item=item)
        return item

    # ---- earlier web chats ----
    def name_chat(self, user_id: str, session: str, title: str) -> None:
        """The first message of a conversation names it in the Earlier chats list (only once)."""
        try:
            self.table.put_item(Item={"pk": _user(user_id), "sk": f"CHAT#{session}", "session": session,
                                      "title": title.strip()[:80] or "Chat", "started": self._now(),
                                      "order": int(self.clock() * 1_000_000)},  # microseconds: no ties
                                ConditionExpression="attribute_not_exists(sk)")
        except ClientError as err:
            if not _conditional(err):
                raise

    def list_chats(self, user_id: str, limit: int = 20) -> list[dict]:
        rows = self.table.query(KeyConditionExpression="pk = :pk AND begins_with(sk, :prefix)",
                                ExpressionAttributeValues={":pk": _user(user_id), ":prefix": "CHAT#"})["Items"]
        rows = sorted((_plain(r) for r in rows), key=lambda r: -int(r.get("order", 0)))[:limit]
        return [{"session": r["session"], "title": r["title"], "started": int(r["started"])} for r in rows]

    def open_chat(self, user_id: str, session: str) -> bool:
        """Continue an earlier chat. Only a conversation under this user's own key can be opened."""
        if self._get(_user(user_id), f"CHAT#{session}") is None:
            return False
        self.table.put_item(Item={"pk": _user(user_id), "sk": "WEBPROFILE", "policy_session": session,
                                  "started": self._now()})
        return True

    def put_web_result(self, user_id: str, job_id: str, activities: list[dict], done: bool) -> dict:
        """Append a job's reply activities for the browser to poll (one writer per job at a time)."""
        current = self._get(_user(user_id), f"WEB#{job_id}") or {}
        item = {"pk": _user(user_id), "sk": f"WEB#{job_id}", "activities": [*current.get("activities", []), *activities],
                "done": done, "ttl": self._now() + WEB_RESULT_SECONDS}
        self.table.put_item(Item=item)
        return item

    def get_web_result(self, user_id: str, job_id: str) -> dict | None:
        return self._get(_user(user_id), f"WEB#{job_id}")

    # ---- settings ----
    def get_settings(self, user_id: str) -> dict[str, str]:
        saved = (self._get(_user(user_id), "SETTINGS") or {}).get("actions", {})
        return {a: ALLOWED if saved.get(a) == ALLOWED else ASK for a in WRITE_ACTIONS}

    def set_setting(self, user_id: str, action: str, value: str) -> dict[str, str]:
        if action not in WRITE_ACTIONS:
            raise ValueError(f"No setting for action: {action}")
        if value not in (ASK, ALLOWED):
            raise ValueError(f"Setting value must be '{ASK}' or '{ALLOWED}'")
        settings = self.get_settings(user_id)
        settings[action] = value
        self.table.put_item(Item={"pk": _user(user_id), "sk": "SETTINGS", "actions": settings})
        return settings

    def is_allowed(self, user_id: str, action: str) -> bool:
        return action in WRITE_ACTIONS and self.get_settings(user_id)[action] == ALLOWED

    # ---- pending actions ----
    def create_pending(self, user_id: str, action: str, payload: dict, extra: dict | None = None) -> dict:
        now = self._now()
        action_id = uuid.uuid4().hex
        item = {"pk": _user(user_id), "sk": f"PENDING#{action_id}", "action_id": action_id, "user_id": user_id,
                "action": action, "payload": payload, "payload_hash": payload_hash(payload), "status": "pending",
                "created_at": now, "expires_at": now + PENDING_SECONDS,
                "ttl": now + PENDING_SECONDS + PENDING_KEEP_SECONDS, **(extra or {})}
        self.table.put_item(Item=item, ConditionExpression="attribute_not_exists(pk)")
        return item

    def get_pending(self, user_id: str, action_id: str) -> dict | None:
        return self._get(_user(user_id), f"PENDING#{action_id}")

    def update_pending_payload(self, user_id: str, action_id: str, payload: dict) -> dict:
        """The relay stores edited card text before it signs."""
        return self._update_pending(user_id, action_id, "pending", payload)

    def claim_pending(self, user_id: str, action_id: str, new_status: str = "running") -> dict:
        """Single use: pending and unexpired to `new_status` in one conditional update."""
        return self._update_pending(user_id, action_id, new_status, None)

    def _update_pending(self, user_id: str, action_id: str, status: str, payload: dict | None) -> dict:
        current = self.get_pending(user_id, action_id)
        if current is None:
            raise ActionUnavailable("not_found")
        now = self._now()
        if current["status"] == "pending" and current["expires_at"] <= now:
            self.set_pending_status(user_id, action_id, "expired", expect="pending")
            raise ActionUnavailable("expired")
        update, values = "SET #s = :new", {":new": status, ":pending": "pending", ":now": now}
        if payload is not None:
            update += ", payload = :payload, payload_hash = :hash"
            values.update({":payload": payload, ":hash": payload_hash(payload)})
        try:
            result = self.table.update_item(
                Key={"pk": _user(user_id), "sk": f"PENDING#{action_id}"}, UpdateExpression=update,
                ConditionExpression="#s = :pending AND expires_at > :now", ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues=values, ReturnValues="ALL_NEW")
        except ClientError as err:
            if _conditional(err):
                raise ActionUnavailable("already_used") from err
            raise
        return _plain(result["Attributes"])

    def open_pending(self, user_id: str) -> list[dict]:
        """The user's approvals still waiting (pending) or already started (running), newest first."""
        rows = self.table.query(KeyConditionExpression="pk = :pk AND begins_with(sk, :prefix)",
                                ExpressionAttributeValues={":pk": _user(user_id), ":prefix": "PENDING#"})["Items"]
        now = self._now()
        live = [r for r in rows if r.get("status") == "running"
                or (r.get("status") == "pending" and int(r.get("expires_at", 0)) > now)]
        return sorted((_plain(r) for r in live), key=lambda r: -int(r.get("created_at", 0)))

    def set_pending_status(self, user_id: str, action_id: str, status: str, expect: str) -> bool:
        return self._move(_user(user_id), f"PENDING#{action_id}", status, expect)

    # ---- alert rules (stored for a later sprint; no FR yet) ----
    def put_rule(self, user_id: str, rule: dict) -> dict:
        item = {**rule, "pk": _user(user_id), "sk": f"RULE#{rule.get('rule_id') or uuid.uuid4().hex}"}
        self.table.put_item(Item=item)
        return item

    # ---- CMS document alerts ----
    def put_cms_rule(self, user_id: str, doc: dict) -> dict:
        """Watch one CMS document; `doc` is what the report says now (the baseline). Re-watching resumes it."""
        item = {"pk": _user(user_id), "sk": f"CMSRULE#{doc['display_id']}", "user_id": user_id, "status": "active",
                WATCH_INDEX_KEY: CMS_ACTIVE, "created_at": self._now(),
                **{k: doc[k] for k in ("kind", "display_id", "version", "title", "updated", "url")}}
        self.table.put_item(Item=item)
        return item

    def get_cms_rule(self, user_id: str, display_id: str) -> dict | None:
        return self._get(_user(user_id), f"CMSRULE#{display_id}")

    def list_cms_rules(self, user_id: str) -> list[dict]:
        rows = self.table.query(KeyConditionExpression="pk = :pk AND begins_with(sk, :prefix)",
                                ExpressionAttributeValues={":pk": _user(user_id), ":prefix": "CMSRULE#"})["Items"]
        return sorted((_plain(r) for r in rows), key=lambda r: r["display_id"])

    def set_cms_rule_status(self, user_id: str, display_id: str, status: str) -> bool:
        """active <-> paused. Only active rules carry the index key, so the job never sees a paused one."""
        if status == "active":
            return self._move(_user(user_id), f"CMSRULE#{display_id}", "active", "paused",
                              f", {WATCH_INDEX_KEY} = :idx", {":idx": CMS_ACTIVE})
        return self._move(_user(user_id), f"CMSRULE#{display_id}", "paused", "active", f" REMOVE {WATCH_INDEX_KEY}")

    def delete_cms_rule(self, user_id: str, display_id: str) -> bool:
        if self.get_cms_rule(user_id, display_id) is None:
            return False
        self.table.delete_item(Key={"pk": _user(user_id), "sk": f"CMSRULE#{display_id}"})
        return True

    def active_cms_rules(self) -> list[dict]:
        rows, start = [], None
        while True:
            params = {"IndexName": WATCH_INDEX, "KeyConditionExpression": f"{WATCH_INDEX_KEY} = :pk",
                      "ExpressionAttributeValues": {":pk": CMS_ACTIVE}}
            page = self.table.query(**params, **({"ExclusiveStartKey": start} if start else {}))
            rows.extend(page["Items"])
            start = page.get("LastEvaluatedKey")
            if not start:
                return [_plain(r) for r in rows]

    def mark_cms_seen(self, user_id: str, display_id: str, current: dict | None) -> bool:
        """New baseline after a notice. Conditional on the rule still existing (a removal wins). A document that
        left the CMS list pauses its rule, so the user is told once, not every run."""
        key = {"pk": _user(user_id), "sk": f"CMSRULE#{display_id}"}
        try:
            if current is None:
                self.table.update_item(Key=key, UpdateExpression=f"SET #s = :paused REMOVE {WATCH_INDEX_KEY}",
                                       ConditionExpression="attribute_exists(sk)",
                                       ExpressionAttributeNames={"#s": "status"},
                                       ExpressionAttributeValues={":paused": "paused"})
            else:
                # Names aliased: url and version are DynamoDB reserved words (seen live as a ValidationException).
                self.table.update_item(Key=key, UpdateExpression="SET #v = :v, #u = :u, #t = :t, #url = :url, "
                                                                 "#la = :now",
                                       ConditionExpression="attribute_exists(sk)",
                                       ExpressionAttributeNames={"#v": "version", "#u": "updated", "#t": "title",
                                                                 "#url": "url", "#la": "last_alert"},
                                       ExpressionAttributeValues={":v": current["version"], ":u": current["updated"],
                                                                  ":t": current["title"], ":url": current["url"],
                                                                  ":now": self._now()})
        except ClientError as err:
            if not _conditional(err):
                raise
            return False
        return True

    def put_alert(self, user_id: str, card: dict) -> dict:
        """A notice for the web chat inbox; shown once, kept 30 days."""
        item = {"pk": _user(user_id), "sk": f"ALERT#{int(self.clock() * 1_000_000)}#{uuid.uuid4().hex[:8]}",
                "card": card, "seen": False, "ttl": self._now() + ALERT_SECONDS}
        self.table.put_item(Item=item)
        return item

    def take_alerts(self, user_id: str, limit: int = 10) -> list[dict]:
        """Unseen notices, oldest first, marked seen. The conditional update means two tabs never both show one."""
        rows = self.table.query(KeyConditionExpression="pk = :pk AND begins_with(sk, :prefix)",
                                ExpressionAttributeValues={":pk": _user(user_id), ":prefix": "ALERT#"})["Items"]
        taken = []
        for row in sorted((_plain(r) for r in rows if not r.get("seen")), key=lambda r: r["sk"])[:limit]:
            try:
                self.table.update_item(Key={"pk": row["pk"], "sk": row["sk"]}, UpdateExpression="SET seen = :yes",
                                       ConditionExpression="seen = :no",
                                       ExpressionAttributeValues={":yes": True, ":no": False})
            except ClientError as err:
                if not _conditional(err):
                    raise
                continue
            taken.append(row["card"])
        return taken

    # ---- Jira approval watches (decided on the approval page) ----
    def put_watch(self, user_id: str, signed: dict) -> dict:
        record = signed["record"]
        if record.get("type") != "watch" or record.get("user") != user_id:
            raise ValueError("not a watch for this user")
        exp = min(int(record["exp"]), self._now() + WATCH_MAX_SECONDS)
        item = {"pk": _user(user_id), "sk": f"WATCH#{record['ticket_key']}", "user_id": user_id,
                "watch_id": record["watch_id"], "ticket": record["ticket_key"], "signed": signed,
                "status": "active", "created_at": self._now(), "ttl": exp}
        self.table.put_item(Item=item)
        return item

    def get_watch(self, user_id: str, ticket: str) -> dict | None:
        item = self._get(_user(user_id), f"WATCH#{ticket}")
        return item if item and int(item.get("ttl", 0)) > self._now() else None  # TTL deletion can lag

    def consume_watch(self, user_id: str, ticket: str, watch_id: str) -> bool:
        """Single use: active to consumed, once, for this exact watch id."""
        return self._move(_user(user_id), f"WATCH#{ticket}", "consumed", "active", "", {":w": watch_id})

    def reactivate_watch(self, user_id: str, ticket: str, watch_id: str) -> bool:
        """Jira refused the transition after the watch was consumed: the approver can decide again."""
        return self._move(_user(user_id), f"WATCH#{ticket}", "active", "consumed", "", {":w": watch_id})

    def close_watch(self, user_id: str, ticket: str, watch_id: str) -> bool:
        return self._move(_user(user_id), f"WATCH#{ticket}", "closed", "active", "", {":w": watch_id})

    # ---- approval nonces ----
    def use_nonce(self, nonce: str, exp: int) -> bool:
        """True the first time a nonce is seen, False on reuse."""
        now = self._now()
        try:
            self.table.put_item(Item={"pk": f"NONCE#{nonce}", "sk": "-", "used_at": now,
                                      "ttl": max(int(exp), now) + NONCE_SECONDS},
                                ConditionExpression="attribute_not_exists(pk)")
        except ClientError as err:
            if _conditional(err):
                return False
            raise
        return True

    # ---- sign-in bindings ----
    @staticmethod
    def _auth_pk(session: str) -> str:
        return "AUTH#" + hashlib.sha256(session.encode()).hexdigest()

    def put_auth(self, session: str, user_id: str, provider: str, request: dict) -> dict:
        now = self._now()
        item = {"pk": self._auth_pk(session), "sk": "-", "session": session, "user_id": user_id,
                "provider": provider, "request": request, "expires_at": now + AUTH_SECONDS,
                "ttl": now + AUTH_SECONDS}
        self.table.put_item(Item=item)
        return item

    def get_auth(self, session: str) -> dict | None:
        item = self._get(self._auth_pk(session), "-")
        return item if item and item["expires_at"] > self._now() else None

    def update_auth(self, session: str, fields: dict) -> None:
        names = {f"#f{i}": k for i, k in enumerate(fields)}
        values = {f":v{i}": v for i, v in enumerate(fields.values())}
        self.table.update_item(Key={"pk": self._auth_pk(session), "sk": "-"},
                               UpdateExpression="SET " + ", ".join(f"#f{i} = :v{i}" for i in range(len(fields))),
                               ConditionExpression="attribute_exists(pk)",
                               ExpressionAttributeNames=names, ExpressionAttributeValues=values)

    def delete_auth(self, session: str) -> None:
        self.table.delete_item(Key={"pk": self._auth_pk(session), "sk": "-"})
