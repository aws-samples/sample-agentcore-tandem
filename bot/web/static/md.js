// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// Minimal, safe Markdown for Tandem replies. parse() turns text into a small block/inline tree (pure, testable in
// Node); toDom() builds elements with createElement/textContent only (never raw HTML), so model or email text
// cannot inject markup. Supported: paragraphs, line breaks, # headings, - and 1. lists, **bold**, *italic*/_italic_,
// `code`, and [text](https://...) links (https only).
(function (root) {
  "use strict";
  const INLINE = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(__[^_\n]+__)|(\*[^*\n]+\*)|(\b_[^_\n]+_\b)|(\[[^\]\n]+\]\(https:\/\/[^)\s]+\))/g;

  function inline(text) {
    const out = [];
    let last = 0;
    for (const m of text.matchAll(INLINE)) {
      if (m.index > last) out.push({ t: "text", v: text.slice(last, m.index) });
      const s = m[0];
      if (m[1]) out.push({ t: "code", v: s.slice(1, -1) });
      else if (m[2] || m[3]) out.push({ t: "b", c: inline(s.slice(2, -2)) });
      else if (m[4] || m[5]) out.push({ t: "i", c: inline(s.slice(1, -1)) });
      else {
        const close = s.indexOf("](");
        out.push({ t: "a", href: s.slice(close + 2, -1), c: inline(s.slice(1, close)) });
      }
      last = m.index + s.length;
    }
    if (last < text.length) out.push({ t: "text", v: text.slice(last) });
    return out;
  }

  function parse(text) {
    const blocks = [];
    let para = null, list = null;
    const end = () => { para = null; list = null; };
    for (const raw of String(text || "").replace(/\r\n?/g, "\n").split("\n")) {
      const line = raw.trimEnd();
      let m;
      if (!line.trim()) { end(); continue; }
      if ((m = line.match(/^(#{1,4})\s+(.*)$/))) { end(); blocks.push({ t: "h", level: m[1].length, c: inline(m[2]) }); continue; }
      if ((m = line.match(/^\s*([-*•])\s+(.*)$/)) || (m = line.match(/^\s*(\d+)[.)]\s+(.*)$/))) {
        const ordered = /\d/.test(m[1]);
        if (!list || list.ordered !== ordered) { para = null; list = { t: "list", ordered, items: [] }; blocks.push(list); }
        list.items.push(inline(m[2]));
        continue;
      }
      list = null;
      if (!para) { para = { t: "p", lines: [] }; blocks.push(para); }
      para.lines.push(inline(line));
    }
    return blocks;
  }

  function toDom(text, doc) {
    const frag = doc.createDocumentFragment();
    const add = (parent, nodes) => {
      for (const n of nodes) {
        if (n.t === "text") parent.appendChild(doc.createTextNode(n.v));
        else if (n.t === "code") { const e = doc.createElement("code"); e.textContent = n.v; parent.appendChild(e); }
        else if (n.t === "a") {
          const e = doc.createElement("a");
          e.href = n.href; e.target = "_blank"; e.rel = "noopener noreferrer"; add(e, n.c); parent.appendChild(e);
        } else { const e = doc.createElement(n.t === "b" ? "strong" : "em"); add(e, n.c); parent.appendChild(e); }
      }
    };
    for (const b of parse(text)) {
      if (b.t === "h") { const e = doc.createElement(`h${Math.min(b.level + 2, 6)}`); add(e, b.c); frag.appendChild(e); }
      else if (b.t === "list") {
        const ul = doc.createElement(b.ordered ? "ol" : "ul");
        for (const item of b.items) { const li = doc.createElement("li"); add(li, item); ul.appendChild(li); }
        frag.appendChild(ul);
      } else {
        const p = doc.createElement("p");
        b.lines.forEach((l, i) => { if (i) p.appendChild(doc.createElement("br")); add(p, l); });
        frag.appendChild(p);
      }
    }
    return frag;
  }

  const api = { parse, inline, toDom };
  if (typeof module === "object" && module.exports) module.exports = api; else root.tandemMarkdown = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
