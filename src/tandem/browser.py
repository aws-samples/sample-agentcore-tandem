# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""one approved website task, run in AgentCore Browser over the Chrome DevTools Protocol.

Only recipes defined here can run. A recipe fixes the site, the start page and the fields; the model can
only propose values, which are validated here, and the user approves the exact (site, recipe, fields)
before anything is typed. Every request the page makes is paused by the CDP Fetch domain and allowed only
when it is https on the recipe's own origin, so the page can't send data anywhere else, and a redirect
off the origin fails. No Playwright: raw CDP over the signed automation websocket (no Node binary).
"""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from tandem import state

RECIPES = {
    "httpbin_pizza": {
        "title": "Test pizza order form (httpbin.org)",
        "origin": "https://httpbin.org",
        "start": "https://httpbin.org/forms/post",
        "fields": {  # name -> (label, kind, rule)
            "custname": ("Customer name", "text", 60),
            "custtel": ("Telephone", "text", 30),
            "custemail": ("Email", "text", 80),
            "size": ("Size", "choice", ("small", "medium", "large")),
            "topping": ("Toppings", "multi", ("bacon", "cheese", "onion", "mushroom")),
            "delivery": ("Delivery time", "time", None),
            "comments": ("Delivery instructions", "text", 300),
        },
        "required": ("custname", "size"),
    },
}
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_TIME = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


class TaskRefused(ValueError):
    """The recipe or a field value is not allowed."""


def validate(recipe_id: str, fields: dict) -> dict:
    """The exact field values that will be typed, or TaskRefused. Unknown fields are refused, not dropped,
    so what the user approves is everything that is sent."""
    recipe = RECIPES.get(recipe_id)
    if recipe is None:
        raise TaskRefused("unknown recipe")
    if not isinstance(fields, dict):
        raise TaskRefused("fields must be an object")
    clean: dict = {}
    for name, value in fields.items():
        if name not in recipe["fields"]:
            raise TaskRefused(f"unknown field {name}"[:60])
        _label, kind, rule = recipe["fields"][name]
        if kind == "multi":
            values = value if isinstance(value, list) else [value]
            if not all(isinstance(v, str) and v in rule for v in values) or len(set(values)) != len(values):
                raise TaskRefused(f"{name} must be some of {', '.join(rule)}")
            if values:
                clean[name] = sorted(values)
            continue
        if not isinstance(value, str):
            raise TaskRefused(f"{name} must be text")
        value = value.strip()
        if kind == "choice" and value not in rule:
            raise TaskRefused(f"{name} must be one of {', '.join(rule)}")
        if kind == "time" and value and not _TIME.match(value):
            raise TaskRefused(f"{name} must be HH:MM")
        if kind == "text" and (len(value) > rule or _CONTROL.search(value)):
            raise TaskRefused(f"{name} is too long or has control characters")
        if value:
            clean[name] = value
    missing = [n for n in recipe["required"] if n not in clean]
    if missing:
        raise TaskRefused(f"missing {', '.join(missing)}")
    return clean


def task_hash(recipe_id: str, fields: dict) -> str:
    """What the approval binds: site, recipe and the exact field values."""
    return state.payload_hash({"origin": RECIPES[recipe_id]["origin"], "recipe": recipe_id, "fields": fields})


def view(recipe_id: str, fields: dict) -> list[tuple[str, str]]:
    """The approval card's facts: every value that will be typed, with its label."""
    recipe = RECIPES[recipe_id]
    rows = [("Website", recipe["start"])]
    for name, (label, _kind, _rule) in recipe["fields"].items():
        if name in fields:
            value = fields[name]
            rows.append((label, ", ".join(value) if isinstance(value, list) else value))
    return rows


def allowed(url: str, origin: str) -> bool:
    parsed, want = urlparse(url), urlparse(origin)
    return parsed.scheme == "https" and parsed.netloc == want.netloc


_FILL = """(fields) => {
  const form = document.querySelector('form');
  if (!form) return 'no form';
  for (const [name, value] of Object.entries(fields)) {
    if (Array.isArray(value)) {
      for (const v of value) { const box = form.querySelector(`input[name="${name}"][value="${v}"]`);
        if (!box) return 'no ' + name; box.checked = true; }
      continue;
    }
    const radio = form.querySelector(`input[type=radio][name="${name}"][value="${value}"]`);
    if (radio) { radio.checked = true; continue; }
    const input = form.querySelector(`[name="${name}"]`);
    if (!input) return 'no ' + name;
    input.value = value;
  }
  form.requestSubmit();
  return 'ok';
}"""


class Cdp:
    """A minimal CDP client on one websocket. Fetch.requestPaused events are answered as they arrive, so the
    origin lock holds while we wait for any other reply or event."""

    def __init__(self, ws, origin: str):
        self.ws, self.origin, self.next_id = ws, origin, 0
        self.blocked: list[str] = []
        self.events: list[dict] = []

    def _send(self, method: str, params: dict | None = None, session: str = "") -> int:
        self.next_id += 1
        message = {"id": self.next_id, "method": method, "params": params or {}}
        if session:
            message["sessionId"] = session
        self.ws.send(json.dumps(message))
        return self.next_id

    def _pump(self, deadline: float) -> dict:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("browser step took too long")
        message = json.loads(self.ws.recv(timeout=remaining))
        if message.get("method") == "Fetch.requestPaused":
            params, session = message["params"], message.get("sessionId", "")
            url = params["request"]["url"]
            if allowed(url, self.origin):
                self._send("Fetch.continueRequest", {"requestId": params["requestId"]}, session)
            else:
                self.blocked.append(urlparse(url).netloc or url[:40])
                self._send("Fetch.failRequest", {"requestId": params["requestId"], "errorReason": "BlockedByClient"},
                           session)
            return {}
        return message

    def call(self, method: str, params: dict | None = None, session: str = "", timeout: float = 20) -> dict:
        wanted, deadline = self._send(method, params, session), time.monotonic() + timeout
        while True:
            message = self._pump(deadline)
            if message.get("id") == wanted:
                if "error" in message:
                    raise RuntimeError(f"{method}: {message['error'].get('message', '')}"[:120])
                return message.get("result", {})
            if message.get("method"):
                self.events.append(message)

    def wait(self, event: str, timeout: float = 20) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            for i, seen in enumerate(self.events):
                if seen["method"] == event:
                    return self.events.pop(i)
            message = self._pump(deadline)
            if message.get("method"):
                self.events.append(message)


def run(recipe_id: str, fields: dict, ws) -> dict:
    """Fill and submit the recipe's form. Returns {"status": "done", "echo": {...}} with what the site
    received, or {"status": "failed", "reason": ...}. `fields` must already be validated."""
    recipe = RECIPES[recipe_id]
    cdp = Cdp(ws, recipe["origin"])
    target = cdp.call("Target.createTarget", {"url": "about:blank"})["targetId"]
    session = cdp.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
    cdp.call("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}, session)
    cdp.call("Page.enable", {}, session)
    cdp.call("Page.navigate", {"url": recipe["start"]}, session)
    cdp.wait("Page.loadEventFired")
    filled = cdp.call("Runtime.callFunctionOn", {
        "functionDeclaration": _FILL, "arguments": [{"value": fields}], "returnByValue": True,
        "executionContextId": _context(cdp, session)}, session)["result"].get("value")
    if filled != "ok":
        return {"status": "failed", "reason": f"the form has changed ({filled})", "blocked": cdp.blocked}
    cdp.wait("Page.loadEventFired")
    page = cdp.call("Runtime.evaluate", {"expression": "JSON.stringify({href: location.href, "
                                                       "body: document.body.innerText})", "returnByValue": True},
                    session)["result"]["value"]
    page = json.loads(page)
    if not allowed(page["href"], recipe["origin"]):
        return {"status": "failed", "reason": "the site moved off its own address", "blocked": cdp.blocked}
    try:
        echo = json.loads(page["body"]).get("form", {})
    except ValueError:
        return {"status": "failed", "reason": "the site's answer was not what I expected", "blocked": cdp.blocked}
    return {"status": "done", "echo": echo, "blocked": cdp.blocked}


def _context(cdp: Cdp, session: str) -> int:
    """The page's main-world execution context (callFunctionOn needs one)."""
    tree = cdp.call("Page.getFrameTree", {}, session)
    world = cdp.call("Page.createIsolatedWorld", {"frameId": tree["frameTree"]["frame"]["id"],
                                                  "worldName": "tandem"}, session)
    return world["executionContextId"]


def matches(fields: dict, echo: dict) -> bool:
    """The site received exactly the approved values (httpbin echoes the form)."""
    for name, value in fields.items():
        got = echo.get(name)
        want = value if isinstance(value, list) else value
        if isinstance(want, list):
            got = sorted(got if isinstance(got, list) else [got])
        if got != want:
            return False
    return True


def connect(region: str, browser_id: str, client=None):
    """Start a browser session and open its signed automation websocket. Returns (ws, stop)."""
    from bedrock_agentcore.tools.browser_client import BrowserClient
    from websockets.sync.client import connect as ws_connect
    browser = client or BrowserClient(region)
    browser.start(identifier=browser_id, name="tandem-task", session_timeout_seconds=300)
    url, headers = browser.generate_ws_headers()
    keep = {k: v for k, v in headers.items() if k in ("Authorization", "X-Amz-Date", "X-Amz-Security-Token",
                                                      "User-Agent")}
    ws = ws_connect(url, additional_headers=keep, max_size=8 * 1024 * 1024, open_timeout=20)

    def stop():
        try:
            ws.close()
        finally:
            browser.stop()
    return ws, stop
