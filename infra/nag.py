# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""cdk-nag AWS Solutions checks for the Tandem stack, with the reason for every suppression.

Run them with `cd infra && cdk synth Tandem -c nag=true` (any unsuppressed finding fails the synth);
tests/test_infra.py runs them on every test run. Each suppression names what is allowed and why.
"""
from __future__ import annotations

from aws_cdk import Aspects, Stack
from cdk_nag import AwsSolutionsChecks, NagPackSuppression, NagSuppressions


def _regex(pattern: str) -> dict:
    return {"regex": f"/{pattern}/g"}


SUPPRESSIONS = [
    NagPackSuppression(id="AwsSolutions-APIG4", reason=(
        "Every route is a Lambda proxy and the relay authenticates each request before any work, fail closed " +
        "(bot/relay.py): /api/messages verifies the Bot Framework JWT (RS256, issuer, audience, msteams key " +
        "endorsement, tenant), which an API Gateway authorizer can't check; the web chat and approval routes verify " +
        "the Entra access token (issuer, audience, tenant, azp, oid); /oauth/callback checks state, nonce and PKCE. " +
        "/web and /web/static/{file} are a public page shell with no data, under a strict CSP.")),
    NagPackSuppression(id="AwsSolutions-COG4", reason=(
        "Tandem's users sign in with Microsoft Entra ID, not Amazon Cognito; the relay verifies the Entra and Bot " +
        "Framework tokens (see AwsSolutions-APIG4).")),
    NagPackSuppression(id="AwsSolutions-APIG2", reason=(
        "Lambda proxy routes with no request models: the relay validates size, JSON shape and every field at the " +
        "trust boundary before any work (bot/relay.py build_job, build_web_job, _approval).")),
    NagPackSuppression(id="AwsSolutions-APIG6", reason=(
        "Execution logging is off on purpose: it can record request headers, bearer tokens included. Access logs " +
        "are on (request id, source IP, route, status, WAF result, latency), encrypted with the data key.")),
    NagPackSuppression(id="AwsSolutions-SMG4", reason=(
        "The bot secret is a Microsoft Entra client secret. Rotating it automatically would need Microsoft Graph " +
        "application permissions that Tandem deliberately doesn't have; rotate it in Entra ID and update the secret " +
        "(docs/deployment.md).")),
    NagPackSuppression(id="AwsSolutions-SQS3", reason=(
        "This queue is the relay's on-failure destination for async invocations, so it is the dead-letter queue. " +
        "An alarm fires on its first message.")),
    NagPackSuppression(id="AwsSolutions-L1", reason=(
        "The Lambdas use Python 3.13, a supported Lambda runtime, to match the AgentCore Runtime (PYTHON_3_13): one " +
        "hash-locked dependency set (uv.lock, bundled with --python-version 3.13) serves both. Upgrade them together.")),
    NagPackSuppression(id="AwsSolutions-IAM4", reason=(
        "The AWS managed Lambda execution policies (CloudWatch Logs, and VPC network interfaces for a function in a " +
        "VPC) are the standard minimum for a Lambda in a VPC."), applies_to=[
        "Policy::arn:<AWS::Partition>:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
        "Policy::arn:<AWS::Partition>:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"]),
    NagPackSuppression(id="AwsSolutions-IAM5", reason=(
        "CDK's grantEncryptDecrypt on the stack's own data key, and its asset read grant for the Runtime code zip in " +
        "the CDK assets bucket: action wildcards on one named resource."), applies_to=[
        "Action::kms:ReEncrypt*", "Action::kms:GenerateDataKey*", "Action::s3:GetObject*", "Action::s3:GetBucket*",
        "Action::s3:List*", _regex(r"^Resource::arn:<AWS::Partition>:s3:::cdk-[a-z0-9]+-assets-.*\/\*$")]),
    NagPackSuppression(id="AwsSolutions-IAM5", reason=(
        "Generated suffixes on resources this stack names: the Secrets Manager secrets of its AgentCore credential " +
        "providers (6-character suffix), its Gateway and workload identities (generated ids), the Runtime's own log " +
        "group (named after the generated runtime id), versions of its jobs function for EventBridge Scheduler, and " +
        "the VPC flow log role's log streams."), applies_to=[
        _regex(r"^Resource::arn:aws:secretsmanager:.*:secret:bedrock-agentcore-identity!default\/oauth2\/tandem-.*-\*$"),
        _regex(r"^Resource::arn:aws:bedrock-agentcore:.*:gateway\/tandem-gateway.*\*$"),
        _regex(r"^Resource::arn:aws:bedrock-agentcore:.*:workload-identity-directory\/default\/workload-identity\/tandem.*\*$"),
        _regex(r"^Resource::arn:aws:logs:.*:log-group:\/aws\/bedrock-agentcore\/runtimes\/\*$"),
        _regex(r"^Resource::<Jobs[A-Za-z0-9]+\.Arn>:\*$"),
        _regex(r"^Resource::<VpcFlowLogs[A-Za-z0-9]+\.Arn>:\*$")]),
    NagPackSuppression(id="AwsSolutions-IAM5", reason=(
        "Actions with no resource type, so IAM can't scope them (checked in the Service Authorization Reference): " +
        "bedrock:InvokeGuardrailChecks takes inline checks and names no guardrail, and xray:PutTraceSegments and " +
        "xray:PutTelemetryRecords have no resource. cloudwatch:PutMetricData is limited to the bedrock-agentcore " +
        "namespace by a condition."), applies_to=["Resource::*"]),
]


def check(stack: Stack) -> None:
    """Add the AWS Solutions checks with the written suppressions above."""
    NagSuppressions.add_stack_suppressions(stack, SUPPRESSIONS)
    Aspects.of(stack).add(AwsSolutionsChecks(verbose=True))
