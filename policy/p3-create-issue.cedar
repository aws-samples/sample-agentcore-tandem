// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P3 Create a Jira issue only after an approval (a click; never Allowed: others see it) for the same summary, once.
permit (
  principal,
  action == AgentCore::Action::"JiraIssues___createIssue",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.tool: "JiraIssues___createIssue",
    output.decision: "click",
    output.itemId: context.input.fields.summary
  }
  && !AgentCore::Action::"JiraIssues___createIssue"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
