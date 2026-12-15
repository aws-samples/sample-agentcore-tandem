// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P3 Send the Jira approval request (an email with the approval link) only after the Enable click for the same subject
// (which carries the watch id), once.
permit (
  principal,
  action == AgentCore::Action::"GraphMail___sendApprovalMail",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.tool: "GraphMail___sendApprovalMail",
    output.decision: "click",
    output.itemId: context.input.message.subject
  }
  && !AgentCore::Action::"GraphMail___sendApprovalMail"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
