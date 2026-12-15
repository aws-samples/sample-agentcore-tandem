// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P3 Start a OneDrive upload only after an approval (click, or Allowed for the Tandem folder) for the same path, once.
// The bytes go to the returned URL from agent code, which Policy cannot see; the decide path
// re-checks the file hash before calling this.
permit (
  principal,
  action == AgentCore::Action::"GraphFiles___createUploadSession",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.tool: "GraphFiles___createUploadSession",
    output.itemId: context.input.path
  }
  && !AgentCore::Action::"GraphFiles___createUploadSession"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
