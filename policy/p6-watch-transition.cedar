// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P6 Jira approvals: a transition from a relay-signed watch the user enabled and the approver's relay-signed
// decision (the Approvals target checks both): same ticket, same transition, once.
permit (
  principal,
  action == AgentCore::Action::"JiraIssues___transitionIssue",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.decision: "watch",
    output.itemId: context.input.issueIdOrKey,
    output.transitionId: context.input.transition.id
  }
  && !AgentCore::Action::"JiraIssues___transitionIssue"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
