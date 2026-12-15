# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import pytest

from tandem import config, gateway
from tests.fakes import FakeGateway, mcp_result, user_jwt

SETTINGS = config.load(env={"TANDEM_TABLE_NAME": "tandem-state", "TANDEM_GATEWAY_URL": "https://gw.test/mcp"})


class RecordingFactory:
    def __init__(self):
        self.kwargs = None

    def __call__(self, **kwargs):
        self.kwargs = kwargs
        return object()


def test_model_tool_list_holds_no_write_tool_and_no_record_approval():
    allowed = set(gateway.MODEL_TOOL_FILTERS["allowed"])
    assert allowed == set(gateway.MODEL_READ_TOOLS) and allowed
    assert not allowed & set(gateway.WRITE_TOOLS)
    assert not allowed & set(gateway.CODE_READ_TOOLS)  # $-named inputs never reach the model
    assert gateway.APPROVAL_TOOL not in allowed
    assert set(gateway.MODEL_TOOL_FILTERS["rejected"]) == {*gateway.CODE_READ_TOOLS, *gateway.WRITE_TOOLS,
                                                            gateway.APPROVAL_TOOL}
    assert set(gateway.READ_TOOLS) == {*gateway.MODEL_READ_TOOLS, *gateway.CODE_READ_TOOLS}
    assert set(gateway.WRITE_TOOLS) == set(gateway.WRITE_RULES)


def test_every_call_carries_user_jwt_and_policy_session():
    factory, token = RecordingFactory(), user_jwt()
    gateway.model_client(SETTINGS, token, "conv-1", "00-abc-def-01", factory=factory)
    assert factory.kwargs["url"] == "https://gw.test/mcp"
    assert factory.kwargs["headers"] == {"Authorization": f"Bearer {token}",
                                         "x-amzn-bedrock-agentcore-policy-session-id": "conv-1",
                                         "traceparent": "00-abc-def-01"}
    assert factory.kwargs["tool_filters"] is gateway.MODEL_TOOL_FILTERS
    with pytest.raises(ValueError):
        gateway.headers(token, "")


def test_caller_maps_policy_denial_and_returns_structured_output():
    server = FakeGateway({"GraphMail___getMessage": mcp_result({"id": "m1"})})
    caller = gateway.Caller(server.client(gateway.headers(user_jwt(), "conv-1")))
    assert caller.call("GraphMail___getMessage", {"messageId": "m1"}) == {"id": "m1"}
    with pytest.raises(gateway.PolicyDenied):
        caller.call(gateway.REPLY, {"messageId": "m1", "comment": "Hi"})
