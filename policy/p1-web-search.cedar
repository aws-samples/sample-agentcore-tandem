// validation: IGNORE_ALL_FINDINGS (one read action for every signed-in user of this gateway is the intent; P0 limits
// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// it to the tenant and P5 forbids sensitive queries. The analyzer reports it as overly permissive.)
// P1 Web search (AgentCore managed connector): a read, permitted by name. Only where the stack adds the Web target.
permit (
  principal,
  action == AgentCore::Action::"Web___WebSearch",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
);
