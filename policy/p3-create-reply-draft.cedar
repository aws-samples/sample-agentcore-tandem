// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P3 Save a reply draft only after an approval (click or Allowed) for the same message and text, once.
permit (
  principal,
  action == AgentCore::Action::"GraphMail___createReplyDraft",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.tool: "GraphMail___createReplyDraft",
    output.itemId: context.input.messageId,
    output.comment: context.input.comment
  }
  && !AgentCore::Action::"GraphMail___createReplyDraft"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
