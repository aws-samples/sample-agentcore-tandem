# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Relay-signed approvals and watches.

The relay signs with an asymmetric KMS key (RSA, RSASSA_PSS_SHA_256). Only the relay role holds
kms:Sign; the agent decide path, the Approvals target and the scheduled jobs hold kms:Verify only,
so none of them can mint an approval. The signature covers the SHA-256 digest of the canonical
JSON of the record, so a record of any size signs the same way.

Approval record: type, user, action_id, tool, decision, payload_hash, fields (what Policy compares:
itemId, comment, transitionId), session (the fresh approval policy session), nonce, exp.
Watch record: type, user, watch_id, ticket_key, cloud_id, transitions (approve, reject ids),
from_status, approver_oid, approver_address, nonce, exp (at most 30 days).
Watch decision: type, user (the requester), watch_id, ticket_key, outcome (approve or reject), approver_oid,
nonce, exp (15 minutes). The relay signs it only after the approver signed in on the approval page and their
Entra object id matched the watch's approver_oid, so the outcome is never taken from an unsigned caller.
"""
from __future__ import annotations
import base64
import hashlib
import secrets
import time

from botocore.exceptions import ClientError

from tandem.state import WATCH_MAX_SECONDS, canonical

ALGORITHM = "RSASSA_PSS_SHA_256"
APPROVAL_SECONDS = 15 * 60
DECISIONS = ("click", "auto", "send", "watch")


class InvalidSignature(Exception):
    """Bad signature, wrong key, expired, or malformed record. Callers fail closed."""


def _digest(record: dict) -> bytes:
    return hashlib.sha256(canonical(record)).digest()


def new_session() -> str:
    """A fresh, unguessable approval policy session id."""
    return f"appr-{secrets.token_hex(16)}"


def approval(user: str, action_id: str, tool: str, decision: str, payload_hash: str, fields: dict,
             clock=time.time) -> dict:
    from tandem.gateway import RULES
    if decision not in DECISIONS or decision == "watch" or decision not in RULES[tool]["decisions"]:
        raise ValueError(f"{tool} cannot be approved with decision {decision}")  # e.g. Send is never auto
    return {"type": "approval", "user": user, "action_id": action_id, "tool": tool, "decision": decision,
            "payload_hash": payload_hash, "fields": fields, "session": new_session(),
            "nonce": secrets.token_hex(16), "exp": int(clock()) + APPROVAL_SECONDS}


def watch(user: str, watch_id: str, ticket_key: str, cloud_id: str, transitions: dict, from_status: str,
          approver_oid: str, approver_address: str, days: int = 30, clock=time.time) -> dict:
    seconds = min(days * 24 * 3600, WATCH_MAX_SECONDS)
    return {"type": "watch", "user": user, "watch_id": watch_id, "ticket_key": ticket_key, "cloud_id": cloud_id,
            "transitions": transitions, "from_status": from_status, "approver_oid": approver_oid,
            "approver_address": approver_address.lower(), "nonce": secrets.token_hex(16),
            "exp": int(clock()) + seconds}


def watch_decision(user: str, watch_id: str, ticket_key: str, outcome: str, approver_oid: str,
                   clock=time.time) -> dict:
    if outcome not in ("approve", "reject"):
        raise ValueError("outcome must be approve or reject")
    return {"type": "watch_decision", "user": user, "watch_id": watch_id, "ticket_key": ticket_key,
            "outcome": outcome, "approver_oid": approver_oid, "nonce": secrets.token_hex(16),
            "exp": int(clock()) + APPROVAL_SECONDS}


def decision_matches(watch: dict, decision: dict) -> bool:
    """The decision is for this watch: same requester, watch, ticket and approver, and a known outcome."""
    return (decision.get("outcome") in ("approve", "reject")
            and all(decision.get(k) == watch.get(k) for k in ("user", "watch_id", "ticket_key", "approver_oid")))


class Signer:
    """Relay only."""

    def __init__(self, kms, key_id: str):
        if not key_id:
            raise ValueError("signing key id is required")
        self.kms, self.key_id = kms, key_id

    def sign(self, record: dict) -> dict:
        result = self.kms.sign(KeyId=self.key_id, Message=_digest(record), MessageType="DIGEST",
                               SigningAlgorithm=ALGORITHM)
        return {"record": record, "signature": base64.b64encode(result["Signature"]).decode()}


class Verifier:
    def __init__(self, kms, key_id: str, clock=time.time):
        if not key_id:
            raise ValueError("signing key id is required")
        self.kms, self.key_id, self.clock = kms, key_id, clock

    def verify(self, signed: dict, kind: str) -> dict:
        """Return the record when the signature is valid, the type is `kind` and it has not expired."""
        try:
            record, signature = signed["record"], base64.b64decode(signed["signature"], validate=True)
        except (KeyError, TypeError, ValueError) as err:
            raise InvalidSignature("malformed") from err
        if not isinstance(record, dict) or record.get("type") != kind:
            raise InvalidSignature("wrong record type")
        try:
            result = self.kms.verify(KeyId=self.key_id, Message=_digest(record), MessageType="DIGEST",
                                     Signature=signature, SigningAlgorithm=ALGORITHM)
        except ClientError as err:
            if err.response["Error"]["Code"] == "KMSInvalidSignatureException":
                raise InvalidSignature("bad signature") from err
            raise  # KMS unavailable: the caller's boundary handles it, nothing is approved
        if not result.get("SignatureValid"):
            raise InvalidSignature("bad signature")
        if not isinstance(record.get("exp"), int) or record["exp"] <= int(self.clock()):
            raise InvalidSignature("expired")
        return record
