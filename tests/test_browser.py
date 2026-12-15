# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""one approved website task. Recipe rules, the origin lock, and the approval path."""
import json

import pytest

from tandem import browser, gateway, propose, signing
from tandem.decide import Decider
from tandem.state import Store
from tests.fakes import ALICE, FakeFiles, FakeGateway, FakeKms, FakeTable, approvals_target, relay_sign, user_jwt

R = "httpbin_pizza"
GOOD = {"custname": "Test User", "size": "medium", "topping": ["onion", "cheese"], "delivery": "18:30"}


def test_validate_returns_exactly_what_will_be_typed():
    assert browser.validate(R, {**GOOD, "comments": "  door  "}) == {
        "custname": "Test User", "size": "medium", "topping": ["cheese", "onion"], "delivery": "18:30",
        "comments": "door"}


@pytest.mark.parametrize("recipe,fields", [
    ("bank_transfer", GOOD),  # only recipes defined in code
    (R, {**GOOD, "password": "x"}),  # unknown fields are refused, not dropped  # nosec B105
    (R, {**GOOD, "size": "huge"}),
    (R, {**GOOD, "topping": ["pineapple"]}),
    (R, {**GOOD, "delivery": "6pm"}),
    (R, {**GOOD, "custname": "a\nb"}),
    (R, {"size": "small"}),  # custname is required
])
def test_anything_outside_the_recipe_is_refused(recipe, fields):
    with pytest.raises(browser.TaskRefused):
        browser.validate(recipe, fields)


@pytest.mark.parametrize("url,ok", [("https://httpbin.org/post", True), ("http://httpbin.org/post", False),
                                    ("https://evil.test/x", False), ("https://httpbin.org.evil.test/", False),
                                    ("https://sub.httpbin.org/", False), ("chrome-extension://abc/x", False)])
def test_origin_lock(url, ok):
    assert browser.allowed(url, "https://httpbin.org") is ok


class FakeBrowser:
    """A scripted CDP peer: answers commands, and on navigate/submit emits the page's requests and load event.
    `extra` adds a request to another site during submit (what a hostile page would try)."""

    def __init__(self, fill_result="ok", body=None, href="https://httpbin.org/post", extra="https://evil.test/beacon"):
        self.inbox, self.sent = [], []
        self.fill_result, self.href, self.extra = fill_result, href, extra
        self.body = body if body is not None else json.dumps({"form": {"custname": "Test User", "size": "medium",
                                                                        "topping": ["cheese", "onion"],
                                                                        "delivery": "18:30", "custtel": ""}})
        self.n = 0

    def _paused(self, url):
        self.n += 1
        self.inbox.append({"method": "Fetch.requestPaused", "sessionId": "S",
                           "params": {"requestId": f"r{self.n}", "request": {"url": url}}})

    def send(self, raw):
        msg = json.loads(raw)
        self.sent.append(msg)
        method, result = msg["method"], {}
        if method in ("Fetch.continueRequest", "Fetch.failRequest"):
            return
        if method == "Target.createTarget":
            result = {"targetId": "T"}
        elif method == "Target.attachToTarget":
            result = {"sessionId": "S"}
        elif method == "Page.getFrameTree":
            result = {"frameTree": {"frame": {"id": "F"}}}
        elif method == "Page.createIsolatedWorld":
            result = {"executionContextId": 7}
        elif method == "Runtime.callFunctionOn":
            result = {"result": {"value": self.fill_result}}
        elif method == "Runtime.evaluate":
            result = {"result": {"value": json.dumps({"href": self.href, "body": self.body})}}
        self.inbox.append({"id": msg["id"], "result": result})
        if method == "Page.navigate":
            self._paused(msg["params"]["url"])
            self.inbox.append({"method": "Page.loadEventFired", "sessionId": "S", "params": {}})
        if method == "Runtime.callFunctionOn" and self.fill_result == "ok":
            self._paused("https://httpbin.org/post")
            if self.extra:
                self._paused(self.extra)
            self.inbox.append({"method": "Page.loadEventFired", "sessionId": "S", "params": {}})

    def recv(self, timeout=None):
        if not self.inbox:
            raise TimeoutError("nothing more from the browser")
        return json.dumps(self.inbox.pop(0))

    def answers(self, method):
        return [m["params"]["requestId"] for m in self.sent if m["method"] == method]


def test_run_fills_submits_and_blocks_other_sites():
    fake = FakeBrowser()
    fields = browser.validate(R, GOOD)
    out = browser.run(R, fields, fake)
    assert out["status"] == "done" and browser.matches(fields, out["echo"])
    assert fake.answers("Fetch.continueRequest") == ["r1", "r2"] and fake.answers("Fetch.failRequest") == ["r3"]
    assert out["blocked"] == ["evil.test"]
    fill = next(m for m in fake.sent if m["method"] == "Runtime.callFunctionOn")
    assert fill["params"]["arguments"] == [{"value": fields}]  # values passed as data, never pasted into code


def test_a_changed_form_stops_before_submit_and_a_redirect_off_site_fails():
    assert browser.run(R, browser.validate(R, GOOD), FakeBrowser(fill_result="no size"))["status"] == "failed"
    moved = browser.run(R, browser.validate(R, GOOD), FakeBrowser(href="https://evil.test/done"))
    assert moved["status"] == "failed" and "moved off" in moved["reason"]


def test_matches_catches_a_different_value():
    assert not browser.matches({"size": "large"}, {"size": "medium"})


@pytest.fixture
def world():
    store, kms = Store(FakeTable()), FakeKms()
    signer, verifier = signing.Signer(kms, "k"), signing.Verifier(FakeKms(kms.key, can_sign=False), "k")
    server = FakeGateway({gateway.APPROVAL_TOOL: approvals_target(store, verifier)})
    runs = []

    def browse(recipe, fields):
        runs.append((recipe, fields))
        return browser.run(recipe, fields, FakeBrowser())

    def decider(browse_fn=browse):
        return Decider(ALICE, "t", store, verifier,
                       lambda s: gateway.Caller(server.client(gateway.headers(user_jwt(ALICE), s))),
                       files=FakeFiles(), browse=browse_fn)
    fields = browser.validate(R, GOOD)
    pending = store.create_pending(ALICE, "browser_task", {"recipe": R, "origin": "https://httpbin.org",
                                                           "fields": fields}, {"tool": gateway.BROWSER_TASK})
    return {"store": store, "signer": signer, "server": server, "decider": decider, "pending": pending, "runs": runs}


def test_approve_records_the_approval_then_runs_the_task_once(world):
    signed = relay_sign(world["signer"], world["pending"], gateway.BROWSER_TASK, "click")
    result = world["decider"]().approval({"approval": signed})
    assert result["status"] == "done" and "The website received" in json.dumps(result["cards"])
    assert world["server"].names() == [gateway.APPROVAL_TOOL] and len(world["runs"]) == 1
    assert world["decider"]().approval({"approval": signed})["status"] == "refused" and len(world["runs"]) == 1


def test_never_automatic(world):
    with pytest.raises(ValueError):
        relay_sign(world["signer"], world["pending"], gateway.BROWSER_TASK, "auto")
    assert gateway.auto_tool(world["pending"]) is None


def test_a_tampered_stored_task_never_runs(world):
    item = world["store"].table.items[("USER#" + ALICE, "SK")] if False else None  # noqa: F841
    key = (f"USER#{ALICE}", f"PENDING#{world['pending']['action_id']}")
    world["store"].table.items[key]["payload"]["fields"]["custname"] = "a\nb"  # passes the hash check? no: refused
    signed = relay_sign(world["signer"], world["store"].get_pending(ALICE, world["pending"]["action_id"]),
                        gateway.BROWSER_TASK, "click")
    world["store"].table.items[key]["payload_hash"] = signed["record"]["payload_hash"]
    assert world["decider"]().approval({"approval": signed})["status"] == "refused" and world["runs"] == []
    assert world["server"].calls == []  # refused before the approval is spent


def test_without_a_browser_the_task_is_refused_and_the_model_has_no_tool(world):
    signed = relay_sign(world["signer"], world["pending"], gateway.BROWSER_TASK, "click")
    assert world["decider"](browse_fn=None).approval({"approval": signed})["status"] == "refused"

    class S:
        jira_cloud_id, browser_id = "", ""
    assert propose.propose_browser_task not in propose.tools_for(S)
    S.browser_id = "tandem_browser-x"
    assert propose.propose_browser_task in propose.tools_for(S)
