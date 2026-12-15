# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""CMS document alerts. Rules are parsed in code, checked hourly against the public reports."""
import json

import httpx
import pytest

from bot.relay import build_web_job
from tandem import cms
from tandem.state import Store
from lambdas.jobs.handler import CmsAlerts
from tests.fakes import ALICE, BOB, FakeConnector, FakeTable
from tests.test_relay import activity, event, relay, token  # noqa: F401  (relay is a fixture)

LCD = {"kind": "LCD", "display_id": "L34425", "version": 46, "title": "MRI of the Head and Neck",
       "updated": "20261110140646", "url": "https://www.cms.gov/medicare-coverage-database/view/lcd.aspx?lcdid=34425"}


class FakeCoverage:
    def __init__(self, docs=None, fail=()):
        self.docs = {k: dict(v) for k, v in (docs or {"LCD": {"L34425": LCD}}).items()}
        self.fail, self.fetches = set(fail), []

    def fetch(self, kind):
        self.fetches.append(kind)
        if kind in self.fail:
            raise httpx.ConnectError("down")
        return {k: dict(v) for k, v in self.docs.get(kind, {}).items()}

    def lookup(self, kind, display_id):
        return self.fetch(kind).get(display_id)


@pytest.mark.parametrize("text,expected", [
    ("watch LCD L34425", ("watch", ("LCD", "L34425"))),
    ("Tell me when l34425 changes", ("watch", ("LCD", "L34425"))),
    ("notify me about article A52451", ("watch", ("Article", "A52451"))),
    ("track NCD 100.3", ("watch", ("NCD", "100.3"))),
    ("stop watching L34425", ("remove", ("LCD", "L34425"))),
    ("my alerts", ("list", None)),
    ("what does L34425 cover?", None),  # an id alone is a question for the model
    ("watch 100.3", None),  # a bare number is not an NCD without the word
    ("track my 3pm", None),
])
def test_rules_are_parsed_from_words_in_code(text, expected):
    assert cms.parse(text) == expected


def test_report_index_keeps_the_newest_version_and_links_the_mcd_page():
    rows = [{"document_display_id": "L1", "document_version": 43, "title": "old", "updated_on_sort": "1"},
            {"document_display_id": "L1", "document_version": 50, "title": "new", "updated_on_sort": "2",
             "url": "https://www.cms.gov/x"}]
    assert cms.index("LCD", rows)["L1"]["version"] == 50
    ncd = cms.index("NCD", [{"document_display_id": "100.3", "document_version": 1, "title": "t",
                             "last_updated_sort": "20260812", "url": "/data/ncd?ncdid=108&ncdver=1"}])["100.3"]
    assert ncd["url"] == "https://www.cms.gov/medicare-coverage-database/view/ncd.aspx?ncdid=108&ncdver=1"


def test_change_says_what_changed():
    assert cms.change(LCD, LCD) is None
    assert "New version 47 (was 46)" in cms.change(LCD, {**LCD, "version": 47, "updated": "20261201000000"})
    assert "Updated 2026-12-01" in cms.change(LCD, {**LCD, "updated": "20261201000000"})
    assert "no longer in the CMS list" in cms.change(LCD, None)


def test_fetch_failure_raises_rather_than_reading_as_empty():
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"data": []})))
    with pytest.raises(ValueError):
        cms.Coverage(client).fetch("LCD")


def _say(relay, text=None, value=None):
    """Everything posted for one message (its text and its cards are separate activities)."""
    before = len(relay.connector.posts)
    relay.handle(event(activity(text=text or "", **({"value": value} if value else {})), token()))
    relay.run_job(relay.jobs[-1])
    return json.dumps([p[2] for p in relay.connector.posts[before:]])


def test_watch_sets_a_rule_with_the_current_baseline_and_never_calls_the_model(relay):
    relay.coverage = FakeCoverage()
    shown = _say(relay, "watch LCD L34425")
    rule = relay.store.get_cms_rule(ALICE, "L34425")
    assert rule["version"] == 46 and rule["status"] == "active" and "Alert set for LCD L34425" in shown
    assert relay.agent.calls == []


def test_unknown_document_or_cms_down_saves_nothing(relay):
    relay.coverage = FakeCoverage()
    assert "couldn't find LCD L99999" in _say(relay, "watch L99999")
    relay.coverage = FakeCoverage(fail={"LCD"})
    assert "couldn't reach the CMS Coverage API" in _say(relay, "watch L34425")
    assert relay.store.list_cms_rules(ALICE) == []


def test_rules_can_be_viewed_paused_resumed_and_removed(relay):
    relay.coverage = FakeCoverage()
    _say(relay, "watch L34425")
    assert "L34425 (on)" in _say(relay, "my alerts")
    assert "paused for L34425" in _say(relay, value={"tandem_action": "cms_pause", "doc": "L34425"})
    assert relay.store.active_cms_rules() == []
    assert "resumed for L34425" in _say(relay, value={"tandem_action": "cms_resume", "doc": "L34425"})
    assert "removed for L34425" in _say(relay, value={"tandem_action": "cms_remove", "doc": "L34425"})
    assert relay.store.get_cms_rule(ALICE, "L34425") is None


def test_a_click_with_a_bad_document_id_is_refused(relay):
    assert "didn't recognise" in _say(relay, value={"tandem_action": "cms_remove", "doc": "CMSRULE#x"})


def test_rule_limit(relay):
    relay.coverage = FakeCoverage({"LCD": {f"L{n:05d}": {**LCD, "display_id": f"L{n:05d}"} for n in range(30)}})
    for n in range(cms.MAX_RULES):
        relay.store.put_cms_rule(ALICE, {**LCD, "display_id": f"L{n:05d}"})
    assert "already have 25" in _say(relay, "watch L00029")


def _job(store, coverage, connector=None):
    return CmsAlerts(store, coverage, connector or FakeConnector())


def test_job_tells_the_web_chat_once_and_moves_the_baseline():
    store = Store(FakeTable())
    store.put_cms_rule(ALICE, LCD)
    store.put_cms_rule(BOB, LCD)
    store.set_cms_rule_status(BOB, "L34425", "paused")
    coverage = FakeCoverage({"LCD": {"L34425": {**LCD, "version": 47, "updated": "20261201000000"}}})
    assert _job(store, coverage).run()["changed"] == 1  # Bob's paused rule is not checked
    assert coverage.fetches == ["LCD"]  # one fetch per report, not per rule
    notice = json.dumps(store.take_alerts(ALICE))
    assert "CMS update: LCD L34425" in notice and "New version 47 (was 46)" in notice
    assert store.take_alerts(ALICE) == [] and store.take_alerts(BOB) == []
    assert store.get_cms_rule(ALICE, "L34425")["version"] == 47
    assert _job(store, coverage).run()["changed"] == 0  # no repeat


def test_job_posts_to_teams_when_the_user_has_a_teams_conversation():
    store, connector = Store(FakeTable()), FakeConnector()
    store.put_profile(ALICE, "https://smba.trafficmanager.net/amer/", "a:conv-1")
    store.put_cms_rule(ALICE, LCD)
    _job(store, FakeCoverage({"LCD": {"L34425": {**LCD, "updated": "20261201000000"}}}), connector).run()
    assert "CMS update" in json.dumps(connector.posts) and store.take_alerts(ALICE) == []


def test_a_failed_report_fetch_never_reads_as_removed():
    store = Store(FakeTable())
    store.put_cms_rule(ALICE, LCD)
    counts = _job(store, FakeCoverage(fail={"LCD"})).run()
    assert counts["skipped"] == 1 and store.take_alerts(ALICE) == []
    assert store.get_cms_rule(ALICE, "L34425")["status"] == "active"


def test_a_removed_document_is_told_once_and_its_rule_paused():
    store = Store(FakeTable())
    store.put_cms_rule(ALICE, LCD)
    _job(store, FakeCoverage({"LCD": {}})).run()
    assert "no longer in the CMS list" in json.dumps(store.take_alerts(ALICE))
    assert store.get_cms_rule(ALICE, "L34425")["status"] == "paused"
    assert _job(store, FakeCoverage({"LCD": {}})).run()["checked"] == 0


def test_web_reply_carries_unseen_notices(relay):
    relay.store.put_alert(ALICE, {"contentType": "application/vnd.microsoft.card.adaptive",
                                  "content": {"body": [{"text": "CMS update: LCD L34425"}]}})
    job = build_web_job(ALICE, {"text": "hello"})
    relay.run_job(job)
    shown = json.dumps(relay.store.get_web_result(ALICE, job["job_id"])["activities"])
    assert "CMS update" in shown and "Here you go." in shown
    assert relay.store.take_alerts(ALICE) == []
