// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P3 Forward a message only after a Send approval for the same message and text, once. Never Allowed.
// The recipients are bound by the signed payload hash.
permit (
  principal,
  action == AgentCore::Action::"GraphMail___forwardMessage",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.tool: "GraphMail___forwardMessage",
    output.decision: "send",
    output.itemId: context.input.messageId,
    output.comment: context.input.comment
  }
  && !AgentCore::Action::"GraphMail___forwardMessage"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
