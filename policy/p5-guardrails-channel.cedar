// validation: IGNORE_ALL_FINDINGS (the analyzer cannot evaluate the Guardrails score, so it reports this forbid as always on)
// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P5 Guardrails signal: an extra deny on channel post text scored as prompt injection.
forbid (
  principal,
  action == AgentCore::Action::"GraphTeams___postChannelMessage",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when guardrails {
  BedrockGuardrails::PromptAttack(["PROMPT_INJECTION"], [context.input.body.content])["PROMPT_INJECTION"].confidenceScore.greaterThan(decimal("0.6"))
};
