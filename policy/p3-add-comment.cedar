// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P3 Comment on a Jira issue only after an approval (a click; never Allowed: others see it) for the same issue, once.
permit (
  principal,
  action == AgentCore::Action::"JiraIssues___addComment",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.tool: "JiraIssues___addComment",
    output.decision: "click",
    output.itemId: context.input.issueIdOrKey
  }
  && !AgentCore::Action::"JiraIssues___addComment"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
