#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""CDK app: one stack, Tandem, in us-east-1. Settings are in cdk.json (see docs/deployment.md)."""
import os
import aws_cdk as cdk
from tandem_stack import TandemStack
app = cdk.App()
stack = TandemStack(app, "Tandem", env=cdk.Environment(account=os.environ.get("CDK_DEFAULT_ACCOUNT"), region="us-east-1"))
cdk.Tags.of(app).add("project", "tandem")  # cost tracking and cleanup
if app.node.try_get_context("nag") in ("true", True):  # cdk synth Tandem -c nag=true: AWS Solutions checks
    from nag import check
    check(stack)
app.synth()
