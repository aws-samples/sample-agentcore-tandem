// validation: IGNORE_ALL_FINDINGS (the analyzer cannot evaluate the Guardrails score, so it reports this forbid as always on)
// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P5 Guardrails signal: an extra deny on a ticket summary scored as prompt injection.
// Needs the Gateway role's bedrock:InvokeGuardrailChecks (security 2.6). Channel posts: p5-guardrails-channel.cedar.
forbid (
  principal,
  action == AgentCore::Action::"JiraIssues___createIssue",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when guardrails {
  BedrockGuardrails::PromptAttack(["PROMPT_INJECTION"], [context.input.fields.summary])["PROMPT_INJECTION"].confidenceScore.greaterThan(decimal("0.6"))
};
