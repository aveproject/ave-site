"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const R = require("../../registry-render");

const ROOT = path.join(__dirname, "../..");
const ATTACK = `<script>alert(1)</script>"'><img src=x onerror=alert(1)>{{x}}$&`;

// A record with the shape of a published one and plain values.
function benign(over = {}) {
  return {
    ave_id: "AVE-2026-00001",
    schema_version: "2.0.0",
    status: "active",
    title: "Plain title",
    attack_class: "Plain class",
    severity: "CRITICAL",
    detection_layer: "content",
    detection_stage: "static_detection",
    confidence_baseline: 0.8,
    component_type: "skill",
    description: "A plain description.",
    behavioral_fingerprint: "Plain fingerprint.",
    indicators_of_compromise: ["plain indicator", "Wrapped in `<system>` tags", "curl -H 'Host: <external-domain>' flag"],
    remediation: "1. Plain step.",
    aivss: { aivss_score: 9.6, cvss_base: 8.5, aars: 7, thm: 1, mitigation_factor: 0.9 },
    owasp_mcp: ["MCP01"], owasp_asi: ["ASI01"], mitre_atlas: ["AML.T0011"],
    derivable_into: ["flow-a", "flow-b"],
    references: [{ tag: "Plain", text: "A plain source", url: "https://example.test/ref" }],
    affected_platforms: ["claude-code"], affected_registries: ["registry.test"],
    researcher: "A Person", published: "2026-04-01T09:00:00Z", last_updated: "2026-10-31T00:00:00Z",
    ...over,
  };
}

// The same record with an attack string in every place a value can go.
function hostile(over = {}) {
  return benign({
    ave_id: ATTACK, schema_version: ATTACK, status: ATTACK, title: ATTACK, attack_class: ATTACK,
    severity: ATTACK, detection_layer: ATTACK, detection_stage: ATTACK, confidence_baseline: ATTACK, component_type: ATTACK,
    description: ATTACK, behavioral_fingerprint: ATTACK, indicators_of_compromise: [ATTACK, "</li></ul><script>alert(2)</script>"],
    remediation: ATTACK,
    aivss: { aivss_score: ATTACK, cvss_base: ATTACK, aars: ATTACK, thm: ATTACK, mitigation_factor: ATTACK },
    owasp_mcp: [ATTACK], owasp_asi: [ATTACK], mitre_atlas: [ATTACK], derivable_into: [ATTACK],
    references: [{ tag: ATTACK, text: ATTACK, url: "https://x.test/\"><script>alert(3)</script>" },
      { tag: "js", text: "javascript", url: "javascript:alert(4)" }, { tag: "http", text: "plain http", url: "http://example.test/a" }],
    affected_platforms: [ATTACK], affected_registries: [ATTACK],
    researcher: ATTACK, published: ATTACK, last_updated: ATTACK,
    merged_into: ATTACK, rejection_reason: ATTACK + " https://y.test/a\"onmouseover=\"alert(5)",
    ...over,
  });
}

const count = (s, needle) => s.split(needle).length - 1;

// A small HTML tokenizer that reads quotes the way a browser does, so a quoted attribute
// value that holds the text onerror=x is not mistaken for an attribute.
const TAG = /<([a-zA-Z][a-zA-Z0-9-]*)((?:\s+[^\s"'<>/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?)*)\s*\/?>/g;
const ATTR = /\s+([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
function parseTags(html) {
  return [...html.matchAll(TAG)].map((m) => ({
    name: m[1].toLowerCase(),
    attrs: [...m[2].matchAll(ATTR)].map((a) => ({ name: a[1].toLowerCase(), value: a[2] ?? a[3] ?? a[4] ?? "" })),
  }));
}
const page = (r) => R.rowHtml(r) + R.drawerHtml(r);
const DECODE = { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'" };
const decode = (s) => s.replace(/&(amp|lt|gt|quot|#39);/g, (m) => DECODE[m]);

// The items of the indicators list, as a browser would show them as text.
function iocTexts(html) {
  const ul = /<ul class="ioc">(.*?)<\/ul>/s.exec(html);
  assert.ok(ul, "the indicators list is there");
  return [...ul[1].matchAll(/<li>(.*?)<\/li>/gs)].map((m) => decode(m[1]));
}

const TAGS_ALLOWED = new Set(["td", "span", "div", "i", "ul", "li", "h3", "h4", "p", "a", "button"]);
const CLASSES_OF_A_PLAIN_PAGE = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "active", "deprecated", "merged", "rejected"]
  .flatMap((x) => [R.sevClass(x), R.statusClass(x)].filter(Boolean))
  .concat(["mcp", "atlas"]));

test("a record full of attack strings makes no tag, script, event handler or style of its own", () => {
  const out = page(hostile());
  assert.ok(!out.includes("<script"), "no script");
  assert.ok(!out.includes("<img"), "no image");
  assert.ok(out.includes("&lt;script&gt;alert(1)&lt;/script&gt;"), "the value is shown, escaped");
  const tags = parseTags(out);
  assert.ok(tags.length > 40, "the tokenizer reads the page");
  assert.equal([...out.matchAll(/<[a-zA-Z]/g)].length, tags.length, "every opening tag is whole: none was cut short by a quote or bracket from a value");
  for (const t of tags) assert.ok(TAGS_ALLOWED.has(t.name), `tag ${t.name} is not one the renderer writes`);
  for (const t of tags) for (const a of t.attrs) assert.ok(!a.name.startsWith("on"), `${a.name} on <${t.name}>`);
  for (const t of tags) for (const a of t.attrs) if (a.name === "style") assert.match(a.value, /^[A-Za-z0-9#%.:;()\-]+$/, `style on <${t.name}>`);
});

test("class names come from a fixed list, never from the record", () => {
  const fixed = new Set();
  for (const sev of ["CRITICAL", "HIGH", "MEDIUM", "LOW"]) for (const status of ["active", "rejected", "merged", "deprecated"]) {
    for (const t of parseTags(page(benign({ severity: sev, status, merged_into: "AVE-2026-00002", rejection_reason: "r" })))) {
      for (const a of t.attrs) if (a.name === "class") a.value.split(/\s+/).filter(Boolean).forEach((c) => fixed.add(c));
    }
  }
  for (const t of parseTags(page(hostile()))) {
    for (const a of t.attrs) if (a.name === "class") for (const c of a.value.split(/\s+/).filter(Boolean)) assert.ok(fixed.has(c), `class ${c} does not come from the fixed list`);
  }
  assert.equal(R.sevClass(ATTACK), "");
  assert.equal(R.sevClass("__proto__"), "");
  assert.equal(R.sevClass("constructor"), "");
  assert.equal(R.statusClass(ATTACK), "");
  assert.equal(R.sevColor("__proto__"), "#5d6f66");
  assert.equal(R.sevClass("HIGH"), "HIGH");
  const badge = R.statusBadge({ status: '"><b>x' });
  assert.equal(badge, '<span class="status-badge ">&quot;&gt;&lt;b&gt;x</span>');
  assert.equal(R.chips(["x"], '"><script>'), '<span class="chip ">x</span>');
});

test("only https addresses become links", () => {
  assert.equal(R.httpsUrl("https://example.test/a"), "https://example.test/a");
  assert.equal(R.httpsUrl("HTTPS://EXAMPLE.test/a"), "HTTPS://EXAMPLE.test/a");
  for (const bad of ["http://example.test/a", "javascript:alert(1)", "data:text/html,<script>", "//example.test/a", "ftp://example.test/a",
    "https://example.test/a b", " javascript:alert(1)", "https:example.test", "", null, undefined, 5, {}]) {
    assert.equal(R.httpsUrl(bad), null, String(bad));
  }
  const out = R.drawerHtml(hostile());
  const hrefs = parseTags(out).flatMap((t) => t.attrs).filter((a) => a.name === "href").map((a) => decode(a.value));
  assert.ok(hrefs.length > 0);
  for (const h of hrefs) assert.ok(/^(https:\/\/|registry\.html#AVE-\d{4}-\d{5}$|#AVE-\d{4}-\d{5}$)/.test(h) || h.startsWith("registry.html#"), `href ${h}`);
  assert.ok(!/href="(javascript|http|data):/i.test(out), "no link to javascript:, http: or data:");
  assert.ok(out.includes("javascript:alert(4)") && out.includes("http://example.test/a"), "the addresses that are not links are still shown, as text");
  const plain = R.drawerHtml(benign());
  assert.ok(plain.includes('<a href="https://example.test/ref" target="_blank" rel="noopener">source</a>'));
});

test("linkify: an https address in a reason is a link that stops at an escaped quote; an http address is text", () => {
  assert.equal(R.linkify('see https://a.test/x"onmouseover="y'), 'see <a href="https://a.test/x" target="_blank" rel="noopener">https://a.test/x</a>&quot;onmouseover=&quot;y');
  assert.equal(R.linkify("see http://a.test/x"), "see http://a.test/x");
  assert.equal(R.linkify("go to https://a.test/x."), 'go to <a href="https://a.test/x" target="_blank" rel="noopener">https://a.test/x</a>.');
  assert.equal(R.linkify("a & <b>"), "a &amp; &lt;b&gt;");
});

test("merged_into is a link only when it is an AVE id", () => {
  const good = R.statusNotice(benign({ status: "merged", merged_into: "AVE-2026-00002" }));
  assert.ok(good.includes('<a href="#AVE-2026-00002">AVE-2026-00002</a>'));
  const bad = R.statusNotice(benign({ status: "merged", merged_into: '"><script>alert(1)</script>' }));
  assert.ok(!bad.includes("<script") && !bad.includes("<a "));
  assert.ok(R.statusNotice(benign({ status: ATTACK })).includes("&lt;script&gt;"));
  assert.equal(R.statusNotice(benign()), "");
});

test("a record with the wrong kind of value in a field does not stop the page", () => {
  const odd = { ave_id: "AVE-2026-00003", title: 5, severity: null, status: "active", indicators_of_compromise: "one string", owasp_mcp: null,
    mitre_atlas: { not: "a list" }, references: "a string", derivable_into: 7, aivss: null, affected_platforms: "x" };
  assert.doesNotThrow(() => page(odd));
  assert.deepEqual(iocTexts(R.drawerHtml(odd)), ["one string"]);
  assert.doesNotThrow(() => page({}));
  assert.deepEqual(R.list(undefined), []);
  assert.deepEqual(R.list("a"), ["a"]);
  assert.deepEqual(R.list(["a"]), ["a"]);
});

test("scores: only a finite number is shown or used in a style", () => {
  const meter = (r) => /width:([^;]*);/.exec(R.rowHtml(r))[1];
  assert.equal(R.scoreText(benign()), "9.6");
  assert.equal(meter(benign()), "96%");
  for (const bad of ["9.6", ATTACK, NaN, Infinity, null, undefined, {}]) {
    const r = benign({ aivss: { aivss_score: bad } });
    delete r.aivss_score;
    assert.equal(R.scoreText(r), "n/a", String(bad));
    assert.equal(meter(r), "0%");
  }
  assert.equal(meter(benign({ aivss: { aivss_score: 12 } })), "100%");
  assert.equal(meter(benign({ aivss: { aivss_score: -3 } })), "0%");
});

test("the indicators of a record are shown as text: markup in them is not parsed", () => {
  const record = benign();
  assert.deepEqual(iocTexts(R.drawerHtml(record)), record.indicators_of_compromise);
  assert.ok(R.drawerHtml(record).includes("&lt;system&gt;"));
  assert.ok(!/<system>|<external-domain>/.test(R.drawerHtml(record)));
  const h = hostile();
  assert.deepEqual(iocTexts(R.drawerHtml(h)), h.indicators_of_compromise);
});

test("a plain record renders the same fields as before: id, title, severity, score, layer, details", () => {
  const row = R.rowHtml(benign());
  for (const s of ['<td class="id" data-label="AVE ID">AVE-2026-00001</td>', "Plain title", '<span class="sev CRITICAL">CRITICAL</span>', '<span class="num">9.6</span>', "background:#a81f15", "content</span></td>"]) {
    assert.ok(row.includes(s), s);
  }
  assert.ok(!row.includes("status-badge"), "an active record has no badge");
  assert.ok(R.rowHtml(benign({ status: "rejected" })).includes('<span class="status-badge rejected">rejected</span>'));
  const d = R.drawerHtml(benign());
  for (const s of ["Plain fingerprint.", "A plain description.", "1. Plain step.", '<span class="chip mcp">MCP01</span>', '<span class="chip atlas">AML.T0011</span>',
    '<span class="link">flow-a</span><span class="arr">&rarr;</span><span class="link">flow-b</span>', "<span class=\"v\">2026-04-01</span>", "claude-code", "registry.test",
    'curl https://api.aveproject.org/records/AVE-2026-00001']) {
    assert.ok(d.includes(s), s);
  }
  assert.equal(R.citeText(benign()), "AVE-2026-00001: Plain title. Agentic Vulnerability Enumeration (AVE). https://github.com/aveproject/ave/blob/main/records/AVE-2026-00001.json");
});

test("registry.html builds no HTML from a record itself: it loads the renderer and has a fixed list of HTML sinks", () => {
  const html = fs.readFileSync(path.join(ROOT, "registry.html"), "utf8");
  const loadRender = html.indexOf('<script src="registry-render.js"></script>');
  assert.ok(loadRender > 0, "registry.html loads registry-render.js");
  assert.ok(loadRender < html.indexOf("const RECORDS = window.RECORDS"), "and loads it before its own script");
  assert.deepEqual(html.match(/\$\{[^}]*\b(?:r|a|ref|rec)\.[^}]*\}/g) || [], [], "no template interpolation of a record in registry.html");
  const sinks = html.split("\n").filter((l) => /innerHTML|outerHTML|insertAdjacentHTML|document\.write/.test(l)).map((l) => l.trim());
  assert.deepEqual(sinks, [
    "$('#countline').innerHTML = countHtml;",
    "rowsEl.innerHTML = '';",
    "tr.innerHTML = AveRender.rowHtml(r);",
    "$('#d-body').innerHTML = AveRender.drawerHtml(r);",
    "document.getElementById('noresult').innerHTML =",
  ], "a new HTML sink has to be added here on purpose, with its values escaped");
});

// The published records, when a checkout of aveproject/ave is at hand (AVE_DIR, or ../ave).
const AVE_RECORDS = path.join(process.env.AVE_DIR || path.join(ROOT, "../ave"), "records");
test("every published record renders to whole, allowed tags, and its indicators come out as the text they are", { skip: !fs.existsSync(AVE_RECORDS) && "needs AVE_DIR or ../ave" }, () => {
  const files = fs.readdirSync(AVE_RECORDS).filter((f) => /^AVE-\d{4}-\d{5}\.json$/.test(f));
  assert.ok(files.length > 0);
  for (const f of files) {
    const record = JSON.parse(fs.readFileSync(path.join(AVE_RECORDS, f), "utf8"));
    const out = page(record);
    const tags = parseTags(out);
    assert.equal([...out.matchAll(/<[a-zA-Z]/g)].length, tags.length, `${f}: every opening tag is whole`);
    for (const t of tags) assert.ok(TAGS_ALLOWED.has(t.name), `${f}: <${t.name}>`);
    assert.deepEqual(iocTexts(R.drawerHtml(record)), record.indicators_of_compromise, `${f}: indicators`);
  }
});
