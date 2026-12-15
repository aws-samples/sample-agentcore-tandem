// validation: IGNORE_ALL_FINDINGS (the analyzer models IAM principals, which carry no tid tag; this Gateway accepts Entra JWTs only)
// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P0 Only users of the configured tenant.
forbid (principal, action, resource == AgentCore::Gateway::"{{GATEWAY_ARN}}")
unless { principal.hasTag("tid") && principal.getTag("tid") == "{{TENANT_ID}}" };
