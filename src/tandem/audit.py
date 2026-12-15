# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Audit log: one JSON line per event to stdout (CloudWatch Logs in us-east-1),
plus span attributes for AgentCore Observability.

Records hold ids, action names, the approval decision, the Policy decision (`policy`: permit or
deny) and the trace id. Any field whose name contains body, content, token, secret or signature
is dropped, as are fields named text, comment, payload, subject or authorization, and errors are
logged by type, never by message.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from contextlib import contextmanager

from opentelemetry import trace

_FORBIDDEN = ("body", "content", "token", "secret", "signature", "jwt")
_FORBIDDEN_NAMES = {"text", "comment", "payload", "subject", "authorization", "message", "args"}


def clean(fields: dict) -> dict:
    return {k: v for k, v in fields.items()
            if k.lower() not in _FORBIDDEN_NAMES and not any(word in k.lower() for word in _FORBIDDEN)}


# each record is also a CloudWatch metric (Embedded Metric Format) when TANDEM_METRICS is on.
# Dimensions are action and result only, from a fixed vocabulary: never a user id, trace id or error text.
METRIC_NAMESPACE = "Tandem"
_RESULTS = {"ok", "error", "accepted", "pending", "denied", "failed", "unknown", "refused", "timeout", "unauthorized",
            "done", "signed", "declined", "rejected", "cancelled", "replaced", "sent", "late", "admin_disabled",
            "connect_required", "watch_store_error", "bookkeeping_error"}
_ACTION = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,59}$")


def _metric(entry: dict) -> dict:
    action, result = str(entry.get("action", "")), str(entry.get("result", ""))
    if not _ACTION.match(action):
        return {}
    dims = {"action": action, "result": result if result in _RESULTS else "other"}
    metrics = [{"Name": "Count", "Unit": "Count"}]
    values = {"Count": 1}
    if isinstance(entry.get("latency_ms"), int):
        metrics.append({"Name": "LatencyMs", "Unit": "Milliseconds"})
        values["LatencyMs"] = entry["latency_ms"]
    return {"_aws": {"Timestamp": int(entry["ts"] * 1000), "CloudWatchMetrics": [
        {"Namespace": METRIC_NAMESPACE, "Dimensions": [["action", "result"]], "Metrics": metrics}]},
        **values, "action": action, "result": dims["result"],
        **({"result_detail": result} if dims["result"] != result else {})}


def record(**fields) -> dict:
    entry = {"ts": round(time.time(), 3), **clean(fields)}
    line = {**entry, **_metric(entry)} if os.environ.get("TANDEM_METRICS") == "on" else entry
    print(json.dumps(line, default=str), file=sys.stdout, flush=True)
    span = trace.get_current_span()
    if span.is_recording():
        for key, value in entry.items():
            if isinstance(value, (str, int, float, bool)):
                span.set_attribute(f"tandem.{key}", value)
    return entry


@contextmanager
def audited(user_id: str, action: str, trace_id: str, target_id: str = "", decision: str = ""):
    """Log one record when the block ends. The block may set target_id, decision or result on the yielded dict."""
    event = {"target_id": target_id, "decision": decision, "result": "ok"}
    start = time.monotonic()
    try:
        yield event
    except Exception as err:
        event["result"] = "error"
        event["error_type"] = type(err).__name__
        raise
    finally:
        record(user_id=user_id, action=action, trace_id=trace_id,
               latency_ms=int((time.monotonic() - start) * 1000), **clean(event))
