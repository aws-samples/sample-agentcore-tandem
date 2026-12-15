// validation: IGNORE_ALL_FINDINGS (an unconditional permit is required so the approval response is recorded (AWS temporal docs pattern))
// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P2 The approval tool must be permitted so its response is recorded in the session.
// The model and the decide path share the user principal, so this limits nothing on its own:
// the controls are the model's tool filter (it never sees this tool) and the target's signature check.
permit (
  principal,
  action == AgentCore::Action::"Approvals___record_approval",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
);
