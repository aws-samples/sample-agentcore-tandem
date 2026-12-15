// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P3 Move a message only after an approval (click or Allowed) for the same message, once.
permit (
  principal,
  action == AgentCore::Action::"GraphMail___moveMessage",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.tool: "GraphMail___moveMessage",
    output.itemId: context.input.messageId
  }
  && !AgentCore::Action::"GraphMail___moveMessage"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
