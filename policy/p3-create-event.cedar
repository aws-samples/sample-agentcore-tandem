// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P3 Create a meeting invite only after an approval (a click; never Allowed: Graph emails every attendee) for the same subject, once.
permit (
  principal,
  action == AgentCore::Action::"GraphCalendar___createEvent",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.tool: "GraphCalendar___createEvent",
    output.decision: "click",
    output.itemId: context.input.subject
  }
  && !AgentCore::Action::"GraphCalendar___createEvent"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
