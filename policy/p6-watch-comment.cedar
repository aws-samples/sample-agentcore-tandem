// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P6 Jira approvals: after a recorded watch decision, one comment (fixed text from code) on the same ticket.
permit (
  principal,
  action == AgentCore::Action::"JiraIssues___addComment",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.decision: "watch",
    output.itemId: context.input.issueIdOrKey
  }
  && !AgentCore::Action::"JiraIssues___addComment"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
