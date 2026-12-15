// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P3 (merged) Send a reply only after a Send approval for the same message and the same text
// within 15 minutes, and only once per approval. Sending is never Allowed.
permit (
  principal,
  action == AgentCore::Action::"GraphMail___replyToMessage",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.tool: "GraphMail___replyToMessage",
    output.decision: "send",
    output.itemId: context.input.messageId,
    output.comment: context.input.comment
  }
  && !AgentCore::Action::"GraphMail___replyToMessage"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
