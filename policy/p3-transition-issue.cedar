// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P3 Move a Jira issue from a card click only after an approval for the same issue and transition, once.
// The email-approval watch path is the separate permit P6.
permit (
  principal,
  action == AgentCore::Action::"JiraIssues___transitionIssue",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.tool: "JiraIssues___transitionIssue",
    output.decision: "click",
    output.itemId: context.input.issueIdOrKey,
    output.transitionId: context.input.transition.id
  }
  && !AgentCore::Action::"JiraIssues___transitionIssue"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
