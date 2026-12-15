# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import pytest

from scripts import admin
from tandem.config import WRITE_CATEGORIES


def test_every_settings_category_has_its_write_tools_and_a_forbid_rule():
    assert set(admin.CATEGORY_TOOLS) == set(WRITE_CATEGORIES)
    rule = admin.forbid_rule("post_teams", "arn:aws:bedrock-agentcore:us-east-1:1:gateway/g")
    assert rule.startswith(admin.setup.IGNORE_FINDINGS) and "forbid (" in rule
    assert '"GraphTeams___postChatMessage"' in rule and '"GraphTeams___postChannelMessage"' in rule


def test_switching_jira_off_forbids_every_jira_write_and_the_approval_email():
    rule = admin.forbid_rule("jira_ticket", "arn:aws:bedrock-agentcore:us-east-1:1:gateway/g")
    for tool in ("JiraIssues___createIssue", "JiraIssues___addComment", "JiraIssues___transitionIssue",
                 "GraphMail___sendApprovalMail"):
        assert f'"{tool}"' in rule


def test_unknown_categories_are_refused():
    assert admin.parse("save_draft, post_teams") == ["save_draft", "post_teams"]
    with pytest.raises(SystemExit):
        admin.parse("send_everything")
