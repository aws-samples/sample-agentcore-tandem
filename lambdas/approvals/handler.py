# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""`Approvals` Gateway Lambda target: `record_approval`.

Turns a relay signature into a Gateway tool response that Policy temporal rules can match.
Input (tool arguments): {"approval": canonical JSON, "signature": base64} for a click, auto or
send approval, or {"watch": canonical JSON, "signature": base64, "decision": canonical JSON,
"decision_signature": base64} for an approver's decision. Both watch records are relay-signed: the
outcome comes only from the signed decision, never from the caller.
Output: {"approved": true, "decision", "tool", "itemId", and "comment" or "transitionId" when the
write rule compares them}. Anything wrong returns {"approved": false, "reason"}; Policy then has
no approval to match, so the write is denied (fail closed).

Single use: an approval's or a decision's nonce is stored once (`NONCE#`); a watch moves from active to
consumed once (`WATCH#`). This role holds kms:Verify only, never kms:Sign.
ponytail: the target cannot see the Gateway principal, so "the record's user is the caller" rests
on Policy sessions being bound to the principal. If Gateway passes the caller's claims in the Lambda context,
this code could compare them too.
"""
from __future__ import annotations
import json

from tandem import audit, config, gateway, signing
from tandem.state import Store


def record_approval(event: dict, store: Store, verifier: signing.Verifier) -> dict:
    kind = "watch" if "watch" in event else "approval"
    try:
        record = json.loads(event[kind])
        record = verifier.verify({"record": record, "signature": event["signature"]}, kind)
    except (signing.InvalidSignature, KeyError, TypeError, ValueError) as err:
        audit.record(action="record_approval", result="refused", reason=type(err).__name__)
        return {"approved": False, "reason": "invalid"}
    user = str(record.get("user", ""))
    if kind == "approval":
        # Cedar temporal predicates match equal fields only, so "click or auto" cannot be said in
        # policy/*.cedar; the decision is checked against the tool's rule here, before the nonce is spent.
        allowed = gateway.RULES.get(str(record.get("tool")), {}).get("decisions", ())
        if record.get("decision") not in allowed or not store.use_nonce(record["nonce"], record["exp"]):
            audit.record(user_id=user, action="record_approval", target_id=record.get("action_id", ""),
                         result="refused", reason="replayed_or_decision")
            return {"approved": False, "reason": "replayed"}
        audit.record(user_id=user, action="record_approval", target_id=record["action_id"],
                     decision=record["decision"], result="approved")
        return {"approved": True, "decision": record["decision"], "tool": record["tool"], **record["fields"]}
    try:
        decision = verifier.verify({"record": json.loads(event["decision"]), "signature": event["decision_signature"]},
                                   "watch_decision")
    except (signing.InvalidSignature, KeyError, TypeError, ValueError) as err:
        audit.record(user_id=user, action="record_approval", target_id=record.get("ticket_key", ""), decision="watch",
                     result="refused", reason=f"decision_{type(err).__name__}")
        return {"approved": False, "reason": "invalid"}
    if not signing.decision_matches(record, decision) or not store.use_nonce(decision["nonce"], decision["exp"]):
        audit.record(user_id=user, action="record_approval", target_id=record.get("ticket_key", ""), decision="watch",
                     result="refused", reason="decision_mismatch_or_replayed")
        return {"approved": False, "reason": "replayed"}
    transition = record.get("transitions", {}).get(decision["outcome"])
    if not transition or not store.consume_watch(user, record["ticket_key"], record["watch_id"]):
        audit.record(user_id=user, action="record_approval", target_id=record.get("ticket_key", ""),
                     decision="watch", result="refused", reason="not_active")
        return {"approved": False, "reason": "not_active"}
    audit.record(user_id=user, action="record_approval", target_id=record["ticket_key"], decision="watch",
                 result="approved", watch_id=record["watch_id"])
    return {"approved": True, "decision": "watch", "tool": "watch", "itemId": record["ticket_key"],
            "transitionId": transition}


_deps: tuple[Store, signing.Verifier] | None = None


def handler(event, context):
    global _deps
    if _deps is None:
        import boto3
        settings = config.load(required=("signing_key_id",))
        table = boto3.resource("dynamodb", region_name=settings.region).Table(settings.table_name)
        _deps = (Store(table), signing.Verifier(boto3.client("kms", region_name=settings.region),
                                                settings.signing_key_id))
    return record_approval(event if isinstance(event, dict) else {}, *_deps)
