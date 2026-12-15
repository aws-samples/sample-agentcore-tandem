// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P3 Post to a channel only after an approval (a click; never Allowed: others see it) for the same channel, once.
permit (
  principal,
  action == AgentCore::Action::"GraphTeams___postChannelMessage",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.tool: "GraphTeams___postChannelMessage",
    output.decision: "click",
    output.itemId: context.input.channelId
  }
  && !AgentCore::Action::"GraphTeams___postChannelMessage"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
