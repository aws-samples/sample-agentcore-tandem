// validation: IGNORE_ALL_FINDINGS (the analyzer cannot evaluate a Guardrails result, so it reports this forbid as always on)
// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P5 Web search: block a query that carries personal, financial, government or credential data (queries leave the
// tenant boundary for the AWS web index, data minimisation). NAME is not listed so public names still work.
forbid (
  principal,
  action == AgentCore::Action::"Web___WebSearch",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when guardrails {
  BedrockGuardrails::SensitiveInformation(["EMAIL", "PHONE", "ADDRESS", "PASSWORD", "PIN", "US_SOCIAL_SECURITY_NUMBER",
    "US_PASSPORT_NUMBER", "US_INDIVIDUAL_TAX_IDENTIFICATION_NUMBER", "DRIVER_ID", "CREDIT_DEBIT_CARD_NUMBER",
    "US_BANK_ACCOUNT_NUMBER", "US_BANK_ROUTING_NUMBER", "INTERNATIONAL_BANK_ACCOUNT_NUMBER", "AWS_ACCESS_KEY",
    "AWS_SECRET_KEY"], [context.input.query]).count() > 0
};
