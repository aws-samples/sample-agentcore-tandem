# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Scheduled job (EventBridge Scheduler, hourly, event {"job": "cms"}): document alerts on the public CMS Medicare
Coverage Database. Each CMS report is fetched once per run; a report that fails to fetch skips its rules (never
reads as 'removed'). A change is told in Teams when the user has a Teams conversation, else kept for the web chat;
the baseline moves only after the notice is saved. No user token, no signing key and no model are used: the reports
are public. (Jira approvals don't need a scheduled job: the approver decides on the approval page.)
"""
from __future__ import annotations

from tandem import audit, cards, cms, config
from tandem.state import Store

class CmsAlerts:
    def __init__(self, store: Store, coverage, connector):
        self.store, self.coverage, self.connector = store, coverage, connector

    def run(self) -> dict:
        counts = {"checked": 0, "changed": 0, "skipped": 0, "errors": 0}
        rules = self.store.active_cms_rules()
        reports: dict[str, dict | None] = {}
        for kind in sorted({r["kind"] for r in rules if r.get("kind") in cms.REPORTS}):
            try:
                reports[kind] = self.coverage.fetch(kind)
            except Exception as err:  # this kind's rules wait for the next run
                reports[kind] = None
                audit.record(action="cms_fetch", target_id=kind, result="error", error_type=type(err).__name__)
        for rule in rules:
            report = reports.get(rule.get("kind"))
            if report is None:
                counts["skipped"] += 1
                continue
            counts["checked"] += 1
            try:
                current = report.get(rule["display_id"])
                what = cms.change(rule, current)
                if what is None:
                    continue
                self._notify(rule, current, what)
                self.store.mark_cms_seen(rule["user_id"], rule["display_id"], current)
                counts["changed"] += 1
                audit.record(user_id=rule["user_id"], action="cms_alert", target_id=rule["display_id"], result="sent")
            except Exception as err:  # one rule must not stop the others; the baseline stays, so it retries
                counts["errors"] += 1
                code = getattr(err, "response", {}).get("Error", {}).get("Code", "")
                audit.record(user_id=rule.get("user_id", ""), action="cms_alert", target_id=rule.get("display_id", ""),
                             result="error", error_type=f"{type(err).__name__}{':' + code if code else ''}")
        return counts

    def _notify(self, rule: dict, current: dict | None, what: str) -> None:
        shown = {**rule, **(current or {})}
        if current is None:
            what += " I've paused this alert; remove it or watch the replacement."
        card = cards.cms_alert_card(shown, what)
        profile = self.store.get_profile(rule["user_id"])
        if profile:
            try:
                self.connector.post(profile["service_url"], profile["conversation_id"],
                                    {"type": "message", "attachments": [card]})
                return
            except Exception as err:  # Teams unreachable: keep it for the web chat instead of losing it
                audit.record(user_id=rule["user_id"], action="cms_alert_post", result="error",
                             error_type=type(err).__name__)
        self.store.put_alert(rule["user_id"], card)


def handler(event, context):
    if (event or {}).get("job") != "cms":
        audit.record(action="jobs", result="ignored")
        return {"status": "ignored"}
    import boto3
    from bot.relay import Connector
    settings = config.load(required=("bot_secret_arn", "bot_app_id", "tenant_id"))
    table = boto3.resource("dynamodb", region_name=settings.region).Table(settings.table_name)
    return CmsAlerts(Store(table), cms.Coverage(), Connector(settings)).run()
