# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""The decide path. No model is called.

Approval: verify the relay's signature, check it is this user's and matches the stored pending
action exactly, claim the action once, record the approval through `Approvals___record_approval`
in the approval's own policy session, then make the one matching write in that same session.
Policy permits the write only because of that recorded approval.

Watch: verify the relay-signed watch and the relay-signed approver decision (the relay signs it only after the
approver signed in on the approval page), re-check the ticket is still in its from-status, record the watch
approval (the target consumes it once), transition, then add a comment. A Jira failure puts the watch back to
active, so the approver can open the approval link again.
"""
from __future__ import annotations
import hashlib
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse

from tandem import audit, cards, gateway, signing
from tandem.state import ActionUnavailable, canonical, payload_hash

UPLOAD = "GraphFiles___createUploadSession"
CLICK_BUTTONS = ("send", "save_draft", "approve", "enable")  # forward uses send
DONE = {gateway.REPLY: "Sent.", gateway.DRAFT: "Saved to your Outlook Drafts folder.",
        gateway.SEND_MAIL: "Approval email sent. The ticket moves when the approver opens the link and decides.",
        "GraphCalendar___createEvent": "Invite sent.", "GraphTeams___postChatMessage": "Posted to Teams.",
        "GraphTeams___postChannelMessage": "Posted to Teams.", UPLOAD: "File saved to OneDrive.",
        "JiraIssues___createIssue": "Ticket created.", gateway.COMMENT: "Comment added.",
        gateway.TRANSITION: "Ticket moved.", "GraphMail___forwardMessage": "Forwarded.",
        "GraphMail___moveMessage": "Moved.", "GraphMail___updateMessage": "Updated.",
        gateway.BROWSER_TASK: "Submitted."}
CHECK_IN = {gateway.REPLY: "your Outlook Sent Items", gateway.DRAFT: "your Outlook Drafts",
            gateway.SEND_MAIL: "your Outlook Sent Items", "GraphCalendar___createEvent": "your Outlook calendar",
            "GraphTeams___postChatMessage": "the Teams chat", "GraphTeams___postChannelMessage": "the Teams channel",
            UPLOAD: "OneDrive", "JiraIssues___createIssue": "Jira", gateway.COMMENT: "Jira",
            gateway.TRANSITION: "Jira", "GraphMail___forwardMessage": "your Outlook Sent Items",
            "GraphMail___moveMessage": "Outlook", "GraphMail___updateMessage": "Outlook",
            gateway.BROWSER_TASK: "the website"}
WHAT = {gateway.REPLY: "your reply", gateway.DRAFT: "your draft", gateway.SEND_MAIL: "the approval email",
        "GraphCalendar___createEvent": "the invite", "GraphTeams___postChatMessage": "the Teams post",
        "GraphTeams___postChannelMessage": "the Teams post", UPLOAD: "the file", "JiraIssues___createIssue": "the ticket",
        gateway.COMMENT: "the comment", gateway.TRANSITION: "the ticket move",
        "GraphMail___forwardMessage": "the forward", "GraphMail___moveMessage": "the move",
        "GraphMail___updateMessage": "the change to the email", gateway.BROWSER_TASK: "the website task"}
WATCH_ATTEMPTS = 3  # a lost watch means the approver's decision can never be recorded
MAX_UPLOAD = 60 * 1024 * 1024  # ponytail: one PUT per file; larger files need chunked ranges


class Refused(Exception):
    pass


@dataclass
class Decider:
    user_id: str
    trace_id: str
    store: Any
    verifier: signing.Verifier
    caller_for: Callable[[str], gateway.Caller]  # policy session id -> Gateway caller with the user's JWT
    files: Any = None  # sandbox reader: read(session, path) -> bytes
    upload: Callable[[str, bytes], dict] | None = None  # PUT to the pre-authenticated upload URL
    browse: Callable[[str, dict], dict] | None = None  # (recipe, fields) -> tandem.browser.run result

    def _log(self, action: str, **fields) -> None:
        audit.record(user_id=self.user_id, action=action, trace_id=self.trace_id, **fields)

    # ---------------- approvals ----------------
    def approval(self, data: dict) -> dict:
        try:
            record, pending, signed_watch = self._check(data)
        except Refused as why:
            self._log("decide", result="refused", reason=str(why))
            return {"status": "refused", "text": "That request can't be completed. Nothing was sent or changed.",
                    "cards": []}
        tool = record["tool"]
        try:
            self.store.claim_pending(self.user_id, pending["action_id"])
        except ActionUnavailable as err:
            self._log(tool, target_id=pending["action_id"], decision=record["decision"], result=f"refused_{err.reason}")
            current = self.store.get_pending(self.user_id, pending["action_id"]) or {}
            text = ("That request has expired. Ask me again." if err.reason == "expired"
                    else "That was already done." if current.get("status") == "done"
                    else "That request can't be repeated. Ask me again.")
            return {"status": "refused", "text": text, "cards": []}
        return self._run(record, pending, data["approval"]["signature"], signed_watch)

    def _check(self, data: dict) -> tuple[dict, dict, dict | None]:
        try:
            record = self.verifier.verify(data["approval"], "approval")
        except (signing.InvalidSignature, KeyError, TypeError) as err:
            raise Refused("bad_signature") from err
        if record["user"] != self.user_id:
            raise Refused("other_user")  # one user's approval never acts for another
        pending = self.store.get_pending(self.user_id, str(record["action_id"]))
        if pending is None:
            raise Refused("no_pending")
        tool, decision = record["tool"], record["decision"]
        if decision == "auto":
            setting = gateway.SETTING.get(pending["action"])
            valid = tool == gateway.auto_tool(pending) and self.store.is_allowed(self.user_id, setting)
        else:
            valid = (tool, decision) in {gateway.click_tool(pending, b) for b in CLICK_BUTTONS}
        if not valid or decision not in gateway.RULES[tool]["decisions"]:
            raise Refused("tool_or_decision")
        if record["payload_hash"] != pending["payload_hash"] or pending["payload_hash"] != payload_hash(pending["payload"]):
            raise Refused("payload_changed")
        if record["fields"] != gateway.approval_fields(tool, _args(pending["payload"])):
            raise Refused("fields")
        if tool == gateway.BROWSER_TASK:  # re-validated: a stored task that fails the recipe never runs
            from tandem import browser
            task = pending["payload"]
            try:
                same = (self.browse is not None and browser.validate(task["recipe"], task["fields"]) == task["fields"]
                        and task["origin"] == browser.RECIPES[task["recipe"]]["origin"])
            except (browser.TaskRefused, KeyError, TypeError):
                same = False
            if not same:
                raise Refused("task_changed")
        signed_watch = None
        if pending["action"] == "email_approval":
            signed_watch = data.get("watch")
            try:
                watch = self.verifier.verify(signed_watch or {}, "watch")
            except signing.InvalidSignature as err:
                raise Refused("bad_watch") from err
            expected = pending["payload"]["_watch"]
            if watch["user"] != self.user_id or any(watch.get(k) != v for k, v in expected.items()):
                raise Refused("watch_mismatch")
        return record, pending, signed_watch

    def _run(self, record: dict, pending: dict, signature: str, signed_watch: dict | None) -> dict:
        tool, action_id = record["tool"], pending["action_id"]
        args = _args(pending["payload"])
        wrote = False
        try:  # the connect is inside: a Gateway outage after the claim must not leave the action "running"
            caller = self.caller_for(record["session"])
            data = self._file_bytes(pending["payload"]) if tool == UPLOAD else None
            out = caller.call(gateway.APPROVAL_TOOL, {"approval": canonical(record).decode(), "signature": signature})
            if out.get("approved") is not True:
                raise gateway.PolicyDenied(gateway.APPROVAL_TOOL)
            wrote = True
            if tool == gateway.BROWSER_TASK:
                return self._browse(record, pending)
            result = self._upload(caller, args, data) if tool == UPLOAD else caller.call(tool, args)
        except gateway.PolicyDenied:
            self.store.set_pending_status(self.user_id, action_id, "denied", expect="running")
            self._log(tool, target_id=action_id, decision=record["decision"], policy="deny", result="denied")
            return {"status": "denied", "text": "", "cards": [cards.denied_card(WHAT[tool].capitalize())]}
        except gateway.ToolUnavailable:
            self.store.set_pending_status(self.user_id, action_id, "failed", expect="running")
            self._log(tool, target_id=action_id, decision=record["decision"], result="unavailable")
            return {"status": "failed", "text": "", "cards": [cards.unavailable_card(WHAT[tool])]}
        except gateway.ConnectRequired as need:
            self.store.set_pending_status(self.user_id, action_id, "pending", expect="running")
            self._log(tool, target_id=action_id, result="connect_required")
            return {"status": "connect", "text": "", "cards": [cards.connect_jira_card(need.url)]}
        except Exception as err:  # boundary: never silent, never resent on our own
            # Nothing written: back to pending (same expiry) so the same card button works again.
            status = "unknown" if wrote else "pending"
            self.store.set_pending_status(self.user_id, action_id, status, expect="running")
            self._log(tool, target_id=action_id, decision=record["decision"], result=status if wrote else "failed",
                      error_type=type(err).__name__)
            if not wrote:
                return {"status": "failed", "text": "", "cards": [cards.not_done_card(WHAT[tool])]}
            return {"status": "unknown", "text": "",
                    "cards": [cards.unknown_result_card(WHAT[tool], CHECK_IN[tool])]}
        # The write happened. Bookkeeping errors from here on are logged, never reported as a failed write.
        self._log(tool, target_id=action_id, decision=record["decision"], policy="permit", result="ok")
        try:
            self.store.set_pending_status(self.user_id, action_id, "done", expect="running")
        except Exception as err:  # still "running": a second click is refused, which is right after a write
            self._log(tool, target_id=action_id, result="bookkeeping_error", error_type=type(err).__name__)
        summary = DONE[tool]
        if signed_watch is not None and not self._store_watch(tool, action_id, signed_watch):
            summary += " I couldn't save the approval request, so the approver's link won't work. Ask me again."
        return {"status": "done", "text": "", "cards": [cards.result_card(summary, _link(result))]}

    def _browse(self, record: dict, pending: dict) -> dict:
        """the approval is recorded and the task re-validated (_check); run exactly the approved task."""
        from tandem import browser
        tool, action_id, payload = record["tool"], pending["action_id"], pending["payload"]
        fields = payload["fields"]
        out = self.browse(payload["recipe"], fields)
        blocked = sorted({b for b in out.get("blocked", []) if "." in b})  # http(s) hosts only, for the log
        if out["status"] != "done":  # stopped before Submit (the page wasn't what the recipe expects)
            self.store.set_pending_status(self.user_id, action_id, "failed", expect="running")
            self._log(tool, target_id=action_id, decision=record["decision"], result="failed",
                      reason=out.get("reason", "")[:80], blocked=",".join(blocked)[:200])
            return {"status": "failed", "text": "", "cards": [cards.not_done_card(f"the website task ({out.get('reason', '')})")]}
        exact = browser.matches(fields, out["echo"])
        self._log(tool, target_id=action_id, decision=record["decision"], result="ok" if exact else "unknown",
                  blocked=",".join(blocked)[:200])
        try:
            self.store.set_pending_status(self.user_id, action_id, "done", expect="running")
        except Exception as err:
            self._log(tool, target_id=action_id, result="bookkeeping_error", error_type=type(err).__name__)
        received = "; ".join(f"{k}: {', '.join(v) if isinstance(v, list) else v}"
                             for k, v in sorted(out["echo"].items()) if v)
        summary = (f"Submitted. The website received: {received}." if exact else
                   f"Submitted, but the website received different values than you approved: {received}. Check it.")
        return {"status": "done", "text": "", "cards": [cards.result_card(summary[:1500])]}

    def _store_watch(self, tool: str, action_id: str, signed_watch: dict) -> bool:
        for attempt in range(WATCH_ATTEMPTS):
            try:
                self.store.put_watch(self.user_id, signed_watch)
                return True
            except Exception as err:
                self._log(tool, target_id=action_id, result="watch_store_error", attempt=attempt + 1,
                          error_type=type(err).__name__)
                if attempt + 1 < WATCH_ATTEMPTS:
                    time.sleep(0.2 * 2 ** attempt)
        return False

    def _file_bytes(self, payload: dict) -> bytes:
        """Re-read the sandbox file and check it is the one the user approved."""
        meta = payload["_file"]
        data = self.files.read(meta["session"], meta["sandbox_path"])
        if hashlib.sha256(data).hexdigest() != meta["sha256"] or len(data) > MAX_UPLOAD:
            raise ValueError("file changed since it was approved")
        return data

    def _upload(self, caller: gateway.Caller, args: dict, data: bytes) -> dict:
        session = caller.call(UPLOAD, args)
        url = str(session.get("uploadUrl", ""))
        host = urlparse(url).hostname or ""
        if urlparse(url).scheme != "https" or not host.endswith(".sharepoint.com"):
            raise ValueError("unexpected upload URL host")
        return self.upload(url, data)

    # ---------------- watches ----------------
    def watch(self, data: dict) -> dict:
        try:
            record = self.verifier.verify(data["watch"], "watch")
            decision = self.verifier.verify(data["decision"], "watch_decision")
        except (signing.InvalidSignature, KeyError, TypeError):
            self._log("watch_decide", result="refused", reason="bad_signature")
            return {"status": "refused", "text": ""}
        outcome, ticket, approver = decision["outcome"], record["ticket_key"], record["approver_address"]
        item = self.store.get_watch(self.user_id, ticket)
        if record["user"] != self.user_id or not signing.decision_matches(record, decision) or not item \
                or item["status"] != "active" or item["watch_id"] != record["watch_id"]:
            self._log("watch_decide", target_id=ticket, result="refused", reason="not_active")
            return {"status": "refused", "text": ""}
        transition = record["transitions"].get(outcome)
        verb = "approved" if outcome == "approve" else "rejected"
        if not transition:
            self.store.close_watch(self.user_id, ticket, record["watch_id"])
            return {"status": "done", "text": f"{approver} {verb} {ticket}. There is no matching status to move it "
                                              "to, so I left it unchanged."}
        caller = self.caller_for(signing.new_session())
        try:
            status = caller.call("JiraIssues___getIssue", {"issueIdOrKey": ticket, "fields": "status"})
            offered = caller.call("JiraIssues___getTransitions", {"issueIdOrKey": ticket}).get("transitions", [])
        except Exception as err:  # Jira unreachable: nothing consumed, the approver can decide again
            self._log("watch_decide", target_id=ticket, result="retry", error_type=type(err).__name__)
            return {"status": "retry", "text": _again(ticket, approver, verb)}
        if status.get("fields", {}).get("status", {}).get("name") != record["from_status"] \
                or transition not in {str(t.get("id")) for t in offered}:
            self.store.close_watch(self.user_id, ticket, record["watch_id"])
            self._log("watch_decide", target_id=ticket, result="status_changed")
            return {"status": "done", "text": f"{ticket} is no longer in {record['from_status']}, so I left it "
                                              f"unchanged after {approver} {verb} it."}
        return self._transition(caller, record, decision, data, transition)

    def _transition(self, caller, record: dict, decision: dict, data: dict, transition: str) -> dict:
        ticket, approver, watch_id = record["ticket_key"], record["approver_address"], record["watch_id"]
        verb = "approved" if decision["outcome"] == "approve" else "rejected"
        try:
            out = caller.call(gateway.APPROVAL_TOOL, {
                "watch": canonical(record).decode(), "signature": data["watch"]["signature"],
                "decision": canonical(decision).decode(), "decision_signature": data["decision"]["signature"]})
        except Exception as err:
            self._log("watch_decide", target_id=ticket, result="retry", error_type=type(err).__name__)
            return {"status": "retry", "text": _again(ticket, approver, verb)}
        if out.get("approved") is not True:
            self._log("watch_decide", target_id=ticket, result="refused", reason="target")
            return {"status": "refused", "text": ""}
        try:
            caller.call(gateway.TRANSITION, {"issueIdOrKey": ticket, "transition": {"id": transition}})
        except gateway.PolicyDenied:
            self._log(gateway.TRANSITION, target_id=ticket, decision="watch", policy="deny", result="denied")
            return {"status": "done", "text": f"Policy blocked moving {ticket}; it is unchanged."}
        except Exception as err:  # Jira refused or failed: the watch goes back to active for a new decision
            self.store.reactivate_watch(self.user_id, ticket, watch_id)
            self._log(gateway.TRANSITION, target_id=ticket, decision="watch", result="retry",
                      error_type=type(err).__name__)
            return {"status": "retry", "text": _again(ticket, approver, verb)}
        self._log(gateway.TRANSITION, target_id=ticket, decision="watch", policy="permit", result="ok")
        note = f"Moved {ticket} after {approver} {verb} it."
        try:  # fixed text from code: the approver signed in to decide, so there is no reply to quote
            caller.call(gateway.COMMENT, {"issueIdOrKey": ticket, "body": {"type": "doc", "version": 1, "content": [
                {"type": "paragraph", "content": [{"type": "text",
                                                   "text": f"{verb.capitalize()} by {approver} in Tandem."}]}]}})
        except Exception as err:  # the move stands; say the comment is missing
            self._log(gateway.COMMENT, target_id=ticket, decision="watch", result="error", error_type=type(err).__name__)
            note += " I couldn't add a comment about it."
        return {"status": "done", "text": note}


def _again(ticket: str, approver: str, verb: str) -> str:
    return (f"{approver} {verb} {ticket}, but Jira didn't respond, so the ticket is unchanged. "
            "The approval link still works: ask them to open it again.")


def _args(payload: dict) -> dict:
    """The write arguments: the payload without local "_" keys."""
    return {k: v for k, v in payload.items() if not k.startswith("_")}


def _link(result: dict) -> str:
    for key in ("webLink", "webUrl"):
        if str(result.get(key, "")).startswith("https://"):
            return result[key]
    return ""
