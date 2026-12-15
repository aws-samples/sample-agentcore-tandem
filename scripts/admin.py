# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Admin switches for Tandem. Applies to the next action; no deploy.

    uv run python scripts/admin.py show
    uv run python scripts/admin.py set --no-auto post_teams,file_write --disabled jira_ticket
    uv run python scripts/admin.py set                      # clears both lists

- no-auto: these actions always ask the employee first, whatever their own settings say (checked by the relay).
- disabled: these actions are turned off. The relay refuses them, and a Cedar forbid rule in AgentCore Policy blocks
  their tools at the Gateway too, so a bug in the relay can't bypass the switch. Changing forbid rules ends open
  policy sessions; Tandem opens a new one per request, so only a request already in flight sees it.
Names are the settings categories: save_draft, create_invite, post_teams, jira_ticket, file_write, organize_email.
jira_ticket covers every Jira write: new tickets, comments, ticket moves and the approval email. While it is off, an
approver's decision on the approval page is refused too; open approval requests expire after their normal 30 days.
"""
from __future__ import annotations
import argparse
import sys
from threading import Event
from pathlib import Path

import boto3

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import setup_agentcore as setup  # noqa: E402
from tandem.config import WRITE_CATEGORIES  # noqa: E402

# Settings category -> the write tools it covers (the Cedar forbid lists these actions).
CATEGORY_TOOLS = {
    "save_draft": ["GraphMail___createReplyDraft"],
    "create_invite": ["GraphCalendar___createEvent"],
    "post_teams": ["GraphTeams___postChatMessage", "GraphTeams___postChannelMessage"],
    "jira_ticket": ["JiraIssues___createIssue", "JiraIssues___addComment", "JiraIssues___transitionIssue",
                    "GraphMail___sendApprovalMail"],
    "file_write": ["GraphFiles___createUploadSession"],
    "organize_email": ["GraphMail___moveMessage", "GraphMail___updateMessage"],
}
FORBID_PREFIX = "admin_forbid_"


def forbid_rule(category: str, gateway_arn: str) -> str:
    actions = ", ".join(f'AgentCore::Action::"{t}"' for t in CATEGORY_TOOLS[category])
    return (f"{setup.IGNORE_FINDINGS} (an admin switch: the analyzer reports a forbid as over-restrictive)\n"
            f"// Admin switch: {category} is turned off for everyone.\n"
            f'forbid (principal, action in [{actions}], resource == AgentCore::Gateway::"{gateway_arn}");\n')


def parse(value: str) -> list[str]:
    names = [n.strip() for n in value.split(",") if n.strip()]
    unknown = [n for n in names if n not in WRITE_CATEGORIES]
    if unknown:
        raise SystemExit(f"unknown categories {unknown}; use {list(WRITE_CATEGORIES)}")
    return names


def delete(control, engine: str, policy_id: str, tries: int = 12) -> None:
    """A rule set a moment ago may still be CREATING, and AgentCore refuses to delete it until it settles."""
    for attempt in range(tries):
        try:
            control.delete_policy(policyEngineId=engine, policyId=policy_id)
            return
        except control.exceptions.ConflictException:
            if attempt + 1 == tries:
                raise
            # Intentional: waits for AgentCore to finish deleting the policy before the next attempt; bounded by `tries`.
            Event().wait(5)


def main(argv: list[str]) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=("show", "set"))
    ap.add_argument("--no-auto", default="")
    ap.add_argument("--disabled", default="")
    args = ap.parse_args(argv)
    out = setup.stack_outputs(boto3.client("cloudformation", region_name=setup.REGION))
    table = boto3.resource("dynamodb", region_name=setup.REGION).Table(out["AdminTableName"])
    if args.command == "show":
        print(table.get_item(Key={"pk": "ADMIN"}).get("Item") or {"no_auto": [], "disabled": []})
        return
    no_auto, disabled = parse(args.no_auto), parse(args.disabled)
    table.put_item(Item={"pk": "ADMIN", "no_auto": no_auto, "disabled": disabled})
    control = boto3.client("bedrock-agentcore-control", region_name=setup.REGION)
    engine, prefix = out["PolicyEngineId"], setup.POLICY_PREFIX + FORBID_PREFIX
    wanted = {prefix + c: forbid_rule(c, out["GatewayArn"]) for c in disabled}
    for policy in setup.pages(control.list_policies, "policies", policyEngineId=engine):
        if policy["name"].startswith(prefix) and policy["name"] not in wanted:
            delete(control, engine, policy["policyId"])
            print("removed", policy["name"])
    setup.upsert_policies(control, engine, list(wanted.items()), out.get("PolicyMode", "ENFORCE"), dry_run=False)
    print("admin settings:", {"no_auto": no_auto, "disabled": disabled})


if __name__ == "__main__":
    main(sys.argv[1:])
