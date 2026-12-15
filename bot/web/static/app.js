// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// Tandem web chat. Sign-in: MSAL (authorization code + PKCE) against the configured Entra tenant.
// Every call sends the Tandem API access token; the relay verifies it. Text is inserted with textContent only.
(async () => {
  "use strict";
  const cfg = JSON.parse(document.getElementById("cfg").textContent);
  const scopes = [cfg.scope];
  const $ = (id) => document.getElementById(id);
  const chat = $("chat");
  const pageUrl = location.origin + location.pathname;
  const APPROVAL = "tandem-approval";
  const asked = new URLSearchParams(location.search);
  if (asked.get("approve")) { // a Jira approval link: keep it across the sign-in redirect, then clean the address bar
    sessionStorage.setItem(APPROVAL, JSON.stringify({
      approve: asked.get("approve"), ticket: asked.get("ticket") || "", from: asked.get("from") || "" }));
    history.replaceState(null, "", pageUrl);
  }

  const app = new msal.PublicClientApplication({
    auth: { clientId: cfg.clientId, authority: `https://login.microsoftonline.com/${cfg.tenantId}`,
            redirectUri: pageUrl, postLogoutRedirectUri: pageUrl },
    cache: { cacheLocation: "sessionStorage" },
  });
  await app.initialize();
  const redirect = await app.handleRedirectPromise().catch((e) => { note(`Sign-in failed: ${e.errorCode || e}`); });
  let account = (redirect && redirect.account) || app.getAllAccounts()[0];

  async function token() {
    try {
      return (await app.acquireTokenSilent({ scopes, account })).accessToken;
    } catch (e) {
      if (e instanceof msal.InteractionRequiredAuthError) { await app.acquireTokenRedirect({ scopes, account }); }
      throw e;
    }
  }

  async function call(method, path, body) {
    const res = await fetch(path, {
      method, headers: { Authorization: `Bearer ${await token()}`, "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined, cache: "no-store",
    });
    if (!res.ok) {
      const err = Object.assign(new Error(`HTTP ${res.status}`), { status: res.status });
      try { err.body = await res.json(); } catch (_) { /* no JSON body */ }
      throw err;
    }
    return res.json();
  }

  function bubble(who, text) {
    const div = document.createElement("div");
    div.className = `msg ${who}`;
    if (who === "tandem") div.appendChild(tandemMarkdown.toDom(text, document)); // formatted as elements, never raw HTML
    else div.textContent = text;
    chat.appendChild(div);
    div.scrollIntoView({ block: "end" });
    return div;
  }
  function note(text) { bubble("note", text); }
  async function showHistory() { // after a refresh: the current conversation, from AgentCore Memory, as text
    try {
      const { turns, alerts } = await call("GET", "web/history");
      const showAlerts = () => { for (const a of alerts || []) renderCard(a.content); }; // alert notices
      if (!turns.length) { showAlerts(); return false; }
      note("Earlier in this chat");
      for (const t of turns) {
        if (t.role === "user") { bubble("me", t.text); continue; }
        // Tandem's turn: its words, then a grey line per card it showed ("[Card] ..." in Memory, no buttons)
        const lines = t.text.split("\n");
        const words = lines.filter((l) => !l.startsWith("[Card] ")).join("\n").trim();
        if (words) bubble("tandem", words);
        for (const l of lines.filter((x) => x.startsWith("[Card] "))) bubble("summary", l.slice(7));
      }
      showAlerts();
      return true;
    } catch (e) {
      return false; // the chat still works without its history
    }
  }

  function renderCard(content) {
    const card = new AdaptiveCards.AdaptiveCard();
    card.onExecuteAction = (action) => {
      if (action instanceof AdaptiveCards.OpenUrlAction) {
        window.open(action.url, "_blank", "noopener,noreferrer");
      } else if (action instanceof AdaptiveCards.SubmitAction) {
        send({ value: action.data }, action.title);
      }
    };
    try {
      card.parse(content);
    } catch (e) {
      bubble("tandem", "I couldn't show this card."); // malformed card: say so instead of failing the whole reply
      return;
    }
    const el = card.render();
    const wrap = document.createElement("div");
    wrap.className = "msg tandem card";
    wrap.appendChild(el);
    chat.appendChild(wrap);
    wrap.scrollIntoView({ block: "end" });
  }

  function render(activity) {
    if (activity.text) bubble("tandem", activity.text);
    for (const att of activity.attachments || []) {
      if (att.contentType === "application/vnd.microsoft.card.adaptive") renderCard(att.content);
    }
  }

  async function send(body, label) {
    bubble("me", label || body.text);
    const working = bubble("note", "Tandem is working...");
    try {
      const { job } = await call("POST", "web/chat", body);
      let shown = 0, delay = 2000;
      const deadline = Date.now() + 10 * 60 * 1000; // a sign-in in another tab can take a few minutes
      while (Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, delay));
        let result;
        try {
          result = await call("GET", `web/result?job=${encodeURIComponent(job)}`);
          delay = 2000;
        } catch (e) { // the job keeps running on the server: a network blip, 429 or 5xx is retried with backoff
          if (e.status === 401 || e.status === 404) throw e;
          delay = Math.min(delay * 2, 15000);
          continue;
        }
        for (; shown < result.activities.length; shown++) render(result.activities[shown]);
        if (shown) working.textContent = result.done ? "" : "Waiting for you to finish signing in...";
        if (result.done) { working.remove(); return; }
      }
      working.textContent = "No answer yet. Try again.";
    } catch (e) {
      working.textContent = `Something went wrong (${e.message}). Try again.`;
    }
  }

  // The Jira approval page: the relay shows and accepts a decision only when the signed-in user is the approver
  // named in the relay-signed request. Text goes in with textContent only.
  async function approvalPage(req) {
    const panel = document.createElement("div");
    panel.className = "msg tandem card";
    const line = (text) => { const p = document.createElement("p"); p.textContent = text; panel.appendChild(p); return p; };
    chat.appendChild(panel);
    let info;
    try {
      info = await call("GET", `web/approval?${new URLSearchParams(req)}`);
    } catch (e) {
      sessionStorage.removeItem(APPROVAL);
      line(e.status === 404 ? "This approval link isn't for the account you signed in with, or it has expired."
        : `Could not load the approval request (${e.message}).`);
      return;
    }
    line(`Jira ticket ${info.ticket} is waiting for your decision. It is now in ${info.from_status}.`);
    if (info.status !== "active") {
      sessionStorage.removeItem(APPROVAL);
      line("This request was already decided or has closed.");
      return;
    }
    const status = line("");
    for (const o of info.outcomes) {
      const b = document.createElement("button");
      b.textContent = `${o.outcome === "approve" ? "Approve" : "Reject"} (moves it to ${o.to})`;
      b.onclick = async () => {
        const buttons = panel.querySelectorAll("button");
        for (const x of buttons) x.disabled = true;
        try {
          status.textContent = (await call("POST", "web/approval", { ...req, outcome: o.outcome })).message;
          sessionStorage.removeItem(APPROVAL);
        } catch (e) {
          status.textContent = (e.body && e.body.message) || `Something went wrong (${e.message}). Try again.`;
          if (e.status === 503) for (const x of buttons) x.disabled = false;
        }
      };
      panel.appendChild(b);
    }
  }

  if (!account) {
    $("signin").hidden = false;
    $("signinBtn").onclick = () => app.loginRedirect({ scopes });
    return;
  }
  $("who").textContent = account.username;
  $("signout").hidden = false;
  $("signout").onclick = () => app.logoutRedirect({ account });
  const approval = sessionStorage.getItem(APPROVAL);
  if (approval) { await approvalPage(JSON.parse(approval)); return; } // no chat on the approval page
  $("earlier").hidden = false;
  $("earlier").onclick = async () => { // pick an earlier conversation to continue
    try {
      const { chats, current } = await call("GET", "web/chats");
      const list = document.createElement("div");
      list.className = "msg tandem card";
      const title = document.createElement("p");
      title.textContent = chats.length ? "Earlier chats: pick one to continue it" : "No earlier chats yet.";
      list.appendChild(title);
      for (const c of chats) {
        const b = document.createElement("button");
        b.textContent = `${new Date(c.started * 1000).toLocaleDateString()} - ${c.title}${c.session === current ? " (current)" : ""}`;
        b.onclick = async () => {
          await call("POST", "web/open", { session: c.session });
          chat.replaceChildren();
          await showHistory();
        };
        list.appendChild(b);
      }
      chat.appendChild(list);
      list.scrollIntoView({ block: "end" });
    } catch (e) { note(`Could not load earlier chats (${e.message}).`); }
  };
  $("newchat").hidden = false;
  $("newchat").onclick = async () => { // a fresh conversation: nothing earlier goes back to the model
    try { await call("POST", "web/new"); } catch (e) { note(`Could not start a new chat (${e.message}).`); return; }
    chat.replaceChildren();
    send({ text: "help" });
  };
  const box = $("text");
  const grow = () => {
    box.style.height = "auto"; // reset first, so scrollHeight measures the text, not the old height
    const wanted = Math.min(box.scrollHeight, 220);
    box.style.height = `${wanted}px`;
  };
  box.addEventListener("input", grow);
  box.addEventListener("keydown", (ev) => { // Enter sends, Shift+Enter is a new line
    if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) { ev.preventDefault(); $("composer").requestSubmit(); }
  });
  $("composer").hidden = false;
  $("composer").onsubmit = (ev) => {
    ev.preventDefault();
    const text = box.value.trim();
    if (!text) return;
    box.value = "";
    grow();
    send({ text });
  };
  box.focus();
  if (!(await showHistory())) send({ text: "help" });
})();
