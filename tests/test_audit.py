# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import json

from tandem import audit


def test_body_content_and_token_fields_are_dropped_and_trace_id_kept(capsys):
    entry = audit.record(user_id="u1", action="GraphMail___replyToMessage", trace_id="00-trace-1",
                         target_id="m1", decision="send", policy="permit", result="ok",
                         body="Dear Dana", comment="the reply text", mail_content="x", access_token="eyJ",  # nosec B106
                         signature="abc", text="hello", payload={"comment": "x"})
    logged = json.loads(capsys.readouterr().out.strip())
    assert logged == entry
    assert {"user_id", "action", "trace_id", "target_id", "decision", "policy", "result"} <= set(logged)
    assert logged["trace_id"] == "00-trace-1"
    for dropped in ("body", "comment", "mail_content", "access_token", "signature", "text", "payload"):
        assert dropped not in logged


def test_metrics_use_only_action_and_a_fixed_result_vocabulary(capsys, monkeypatch):
    import json
    monkeypatch.setenv("TANDEM_METRICS", "on")
    audit.record(user_id="u-1", action="model_call", result="ok", trace_id="t-9", latency_ms=1200)
    audit.record(user_id="u-1", action="relay_job", result="Some error text", trace_id="t-9")
    first, second = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    spec = first["_aws"]["CloudWatchMetrics"][0]
    assert spec["Namespace"] == "Tandem" and spec["Dimensions"] == [["action", "result"]]
    assert first["LatencyMs"] == 1200 and first["Count"] == 1
    assert second["result"] == "other" and second["result_detail"] == "Some error text"  # kept in the log only
