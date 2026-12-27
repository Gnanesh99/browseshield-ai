// Tests for extension/report/. Run from the repo root with: node --test tests/report.test.js
// Uses only Node's built-in test runner. The page is a small stand-in whose elements
// refuse everything the report does not need, such as innerHTML. No network calls.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");

const EXTENSION = path.join(__dirname, "../extension");
const {
  LIMITATIONS, STATUS_TEXT, buildReport, filterFindings, headline, sortFindings, visibleText,
} = require("../extension/report/report.js");
const { reportNodes } = require("../extension/report/report_view.js");
const { FILE_POLICY, reportFileName } = require("../extension/report/report_file.js");

// --- Stand-in page -----------------------------------------------------------------

class FakeElement {
  constructor(tag) {
    Object.assign(this, { tag, className: "", hidden: false, children: [], text: "", attributes: {}, listeners: {} });
    Object.seal(this);   // setting innerHTML or anything else unknown throws
  }
  set textContent(value) {
    this.children = [];
    this.text = String(value);
  }
  get textContent() {
    return this.text + this.children.map((child) => child.textContent).join("");
  }
  append(...nodes) {
    for (const node of nodes) assert.ok(node instanceof FakeElement);
    this.children.push(...nodes);
  }
  setAttribute(name, value) {
    this.attributes[name] = value;
  }
  addEventListener(name, listener) {
    this.listeners[name] = listener;
  }
  all() {
    return [this, ...this.children.flatMap((child) => child.all())];
  }
}
const doc = { createElement: (tag) => new FakeElement(tag) };

function render(result, { interactive = true, name = "shop.zip" } = {}) {
  const root = new FakeElement("main");
  root.append(...reportNodes(doc, buildReport(result, name), { interactive }));
  return { root, text: root.textContent, all: root.all() };
}

// --- Sample answers -----------------------------------------------------------------

const check = (status, extra = {}) => ({
  name: "Code (Semgrep)", status, message: "message", details: [], tool: "Semgrep", tool_version: "1.190.0", ...extra,
});
const finding = (severity, confidence, extra = {}) => ({
  rule_id: "exec-js-eval", name: "Code run from a string", category: "execution", severity, confidence,
  file: "src/a.js", line: 7, evidence: "eval([masked, 9 characters])", impact: "the impact", fix: "the fix",
  notes: [], ...extra,
});

function answer(changes = {}) {
  const findings = changes.findings || [];
  const count = (severity) => findings.filter((f) => f.severity === severity).length;
  return {
    scanned_at: "2026-12-24T10:20:30+00:00",
    rule_set: { name: "BrowseShield local rules", rules: 25, fingerprint: "0123456789ab" },
    checks: [
      check("completed"),
      { name: "npm packages (npm audit)", status: "not_requested", message: "Not checked.", details: [] },
      check("not_requested", { name: "Python packages (pip-audit)", tool: "pip-audit", tool_version: null }),
    ],
    findings_total: findings.length,
    severity_counts: Object.fromEntries(["Critical", "High", "Medium", "Low"].map((s) => [s, count(s)])),
    findings,
    not_shown: { total: 0, by_rule: {}, message: "" },
    skipped_folders: {}, skipped_files: [], skipped_files_total: 0, files_extracted: 3,
    ...changes,
  };
}

// --- Headline and statuses ----------------------------------------------------------

test("headline for each situation", () => {
  const h = (total, ...statuses) => headline(total, statuses.map((status) => ({ status })));
  assert.strictEqual(h(12, "completed", "nothing_to_check"), "12 findings");
  assert.strictEqual(h(1, "completed", "not_requested"), "1 finding");
  assert.strictEqual(h(12, "completed", "could_not_run"), "12 findings, but the check is not complete");
  assert.strictEqual(h(0, "completed", "not_requested"), "No findings in the checks that ran");
  assert.strictEqual(h(0, "completed", "could_not_run"), "Not complete: no full result for some checks");
  assert.strictEqual(h(0, "incomplete"), "Not complete: no full result for some checks");
  assert.strictEqual(h(0, "could_not_run", "not_requested"), "No result: nothing could be checked");
  assert.strictEqual(h(0, "nothing_to_check"), "No result: nothing could be checked");
  assert.strictEqual(h(0), "No result: nothing could be checked");
});

test("a check that failed, stopped or is unknown never gives a 'no findings' headline", () => {
  const good = ["completed", "nothing_to_check", "not_requested"];
  for (const bad of ["could_not_run", "incomplete", "new-status", "", undefined]) {
    for (const other of [...good, bad]) {
      for (const checks of [[{ status: bad }, { status: other }], [{ status: other }, { status: bad }]]) {
        assert.doesNotMatch(headline(0, checks), /no findings/i, `${bad} with ${other}`);
        assert.match(headline(3, checks), /not complete/);
      }
    }
  }
});

test("every check is shown with its status and reasons", () => {
  for (const [status, text] of Object.entries(STATUS_TEXT)) {
    const shown = render(answer({ checks: [check(status, { message: "the reason", details: ["a.js: too large"] })] }));
    for (const part of [`Code (Semgrep): ${text}`, "the reason", "a.js: too large"]) {
      assert.ok(shown.text.includes(part), `${status}: ${part}`);
    }
    const box = shown.all.find((node) => node.className.startsWith("check "));
    assert.strictEqual(box.className, status === "completed" ? "check done" : "check attention");
  }
  assert.match(render(answer({ checks: [check("odd")] })).text, /Not complete \(unknown status: odd\)/);
});

test("'How to fix' is shown on the page and in the download, only as text", () => {
  const how_to_fix = { text: "Run <b>this</b>", command: "pip freeze | Out-File -Encoding utf8 requirements.txt" };
  for (const interactive of [true, false]) {
    const page = render(answer({ checks: [check("could_not_run", { how_to_fix })] }), { interactive });
    assert.ok(page.text.includes("Could not run"));
    assert.ok(page.text.includes(`How to fix${how_to_fix.text}${how_to_fix.command}`));
    assert.ok(page.all.some((node) => node.tag === "code" && node.text === how_to_fix.command));
    assert.ok(!page.all.some((node) => node.tag === "b"));
  }
  assert.doesNotMatch(render(answer()).text, /How to fix/);
});

// --- Header ------------------------------------------------------------------------

test("project, date, versions and rule set are on the page and in the download", () => {
  for (const interactive of [true, false]) {
    const { text } = render(answer(), { interactive });
    assert.match(text, /Project \(ZIP file\)shop\.zip/);
    assert.match(text, /Scan date2\d December 2026/);
    assert.match(text, /Semgrep1\.190\.0/);
    assert.match(text, /pip-auditnot used \(check not selected\)/);
    assert.match(text, /BrowseShield local rules, 25 rules, fingerprint 0123456789ab/);
  }
});

test("a version that is not known is not guessed", () => {
  assert.match(render(answer({ checks: [check("could_not_run", { tool_version: null })] })).text,
    /Semgrepversion not known/);
});

test("an answer without a date or checks is refused", () => {
  assert.throws(() => buildReport(answer({ scanned_at: undefined }), "a.zip"));
  assert.throws(() => buildReport(answer({ checks: undefined }), "a.zip"));
});

test("limitations are always shown", () => {
  for (const interactive of [true, false]) {
    for (const findings of [[], [finding("High", "High")]]) {
      const { text } = render(answer({ findings }), { interactive });
      for (const limitation of LIMITATIONS) assert.ok(text.includes(limitation));
    }
  }
  assert.match(LIMITATIONS[0], /cannot find every vulnerability/);
});

// --- Findings ----------------------------------------------------------------------

test("sorted by severity, then confidence, else in the given order", () => {
  const list = [["Low", "High"], ["High", "Low"], ["Odd", "High"], ["Critical", "Low"], ["High", "High"], ["High", "Low"]]
    .map(([severity, confidence], line) => finding(severity, confidence, { line }));
  assert.deepStrictEqual(sortFindings(list).map((f) => f.line), [3, 4, 1, 5, 0, 2]);
  assert.deepStrictEqual(list.map((f) => f.line), [0, 1, 2, 3, 4, 5]);   // the input is not changed
});

test("every field of a finding is shown", () => {
  const { text } = render(answer({ findings: [finding("High", "Medium", { notes: ["in a test folder"] })] }));
  for (const part of ["Code run from a string", "SeverityHigh", "ConfidenceMedium", "Filesrc/a.js", "Line7",
    "eval([masked, 9 characters])", "Impactthe impact", "Suggested fixthe fix", "Rule IDexec-js-eval",
    "Notein a test folder"]) assert.ok(text.includes(part), part);
});

test("filter buttons show one severity; the download has all findings and no buttons", () => {
  const result = answer({ findings: [finding("Low", "High"), finding("High", "High"), finding("High", "Low")] });
  const { all } = render(result);
  const buttons = all.filter((node) => node.tag === "button");
  const articles = all.filter((node) => node.tag === "article");
  const visible = () => articles.filter((node) => !node.hidden).length;
  assert.deepStrictEqual(buttons.map((b) => b.text), ["All: 3", "Critical: 0", "High: 2", "Medium: 0", "Low: 1"]);
  for (const [index, expected] of [[2, 2], [4, 1], [1, 0], [0, 3]]) {
    buttons[index].listeners.click();
    assert.strictEqual(visible(), expected);
    assert.deepStrictEqual(buttons.map((b) => b.attributes["aria-pressed"]),
      buttons.map((_, i) => String(i === index)));
  }
  assert.strictEqual(filterFindings(result.findings, null).length, 3);

  const file = render(result, { interactive: false });
  assert.strictEqual(file.all.filter((node) => node.tag === "article" && !node.hidden).length, 3);
  assert.ok(!file.all.some((node) => node.tag === "button"));
});

test("findings that were cut off are mentioned", () => {
  const { text } = render(answer({
    findings: [finding("High", "High")], findings_total: 13,
    severity_counts: { Critical: 0, High: 13, Medium: 0, Low: 0 },
    not_shown: { total: 12, by_rule: { "exec-js-eval": 12 }, message: "" },
  }));
  for (const part of ["13 findings", "12 more not shown", "exec-js-eval: 12", "Showing 1 of 13"]) {
    assert.ok(text.includes(part), part);
  }
});

// --- Hostile text -------------------------------------------------------------------

const HOSTILE = [
  "<img src=x onerror=alert(1)>.js",
  "</script><script>alert(1)</script>",
  "</style></title><svg onload=alert(1)>",
  "\" onmouseover=\"alert(1)",
  "javascript:alert(1)",
  "x".repeat(5000),
];

test("hidden and direction-changing characters are made visible", () => {
  assert.strictEqual(visibleText("photo\u202Egpj.exe"), "photo[U+202E]gpj.exe");
  for (const code of [0, 7, 0x0A, 0x0D, 0x1B, 0x7F, 0x85, 0xA0, 0xAD, 0x61C, 0x200B, 0x200D, 0x200F, 0x2028, 0x2066,
    0x2069, 0x3000, 0x3164, 0xD800, 0xE000, 0xFE0F, 0xFEFF, 0xE0041]) {
    const name = `[U+${code.toString(16).toUpperCase().padStart(4, "0")}]`;
    assert.strictEqual(visibleText(`a${String.fromCodePoint(code)}b`), `a${name}b`);
  }
  for (const normal of ["a b\tc", "é ü ñ", "漢字", "עברית", "हिन्दी", "😀"]) assert.strictEqual(visibleText(normal), normal);
  assert.strictEqual(visibleText(undefined), "");
});

test("hostile text is only ever text, in every field, on the page and in the download", () => {
  const everywhere = (value) => answer({
    checks: [check("incomplete", { name: value, message: value, details: [value], tool: value, tool_version: value })],
    findings: [finding("High", "High", {
      rule_id: value, name: value, file: value, line: value, evidence: value, impact: value, fix: value, notes: [value],
    })],
    not_shown: { total: 1, by_rule: { [value]: 1 }, message: value },
    skipped_folders: { [value]: 1 }, skipped_files: [value], skipped_files_total: 2,
    rule_set: { name: value, rules: 1, fingerprint: value },
  });
  for (const interactive of [true, false]) {
    const plain = render(everywhere("plain"), { interactive, name: "plain" });
    const shape = (page) => page.all.map((node) => [node.tag, node.className, node.attributes]);
    for (const value of HOSTILE) {
      const page = render(everywhere(value), { interactive, name: value });
      assert.ok(page.text.includes(value));
      assert.deepStrictEqual(shape(page), shape(plain));   // no new element, class or attribute
    }
    const reversed = render(everywhere("a\u202Eb"), { interactive, name: "a\u202Eb" });
    assert.ok(!reversed.text.includes("\u202E"));
    assert.ok(reversed.text.includes("Project (ZIP file)a[U+202E]b"));
  }
  for (const node of render(everywhere("plain")).all) {
    assert.ok(["main", "h2", "h3", "h4", "dl", "dt", "dd", "bdi", "code", "div", "p", "ul", "li", "strong", "button",
      "article", "details", "summary"].includes(node.tag), node.tag);
  }
});

// --- Rules for the whole extension ----------------------------------------------------

const files = fs.readdirSync(EXTENSION, { recursive: true }).map(String);
const read = (name) => fs.readFileSync(path.join(EXTENSION, name), "utf8");

test("no code that turns text into HTML or code", () => {
  const scripts = files.filter((name) => name.endsWith(".js"));
  assert.ok(scripts.length >= 10);
  for (const name of scripts) {
    assert.doesNotMatch(read(name), new RegExp("\\.innerHTML|\\.outerHTML\\s*\\+?=|insertAdjacentHTML|document\\.write|" +
      "DOMParser|createContextualFragment|setHTML|srcdoc|\\beval\\(|new Function"), name);
  }
});

test("pages have no inline scripts, styles or handlers", () => {
  for (const name of files.filter((file) => file.endsWith(".html"))) {
    const html = read(name);
    assert.doesNotMatch(html, /<script(?![^>]*\ssrc=)|<style|\sstyle=|\son\w+=|javascript:|src="https?:/i, name);
  }
});

test("every page has the Trusted Types line, before anything is loaded", () => {
  const line = `<meta http-equiv="Content-Security-Policy" content="require-trusted-types-for 'script'; ` +
    `trusted-types 'none'">`;
  const pages = files.filter((file) => /\.html?$/i.test(file));
  assert.ok(pages.length >= 2);
  for (const name of pages) {
    const html = read(name).replace(/<!--[\s\S]*?-->/g, "");   // a line in a comment does not count
    const at = html.indexOf(line);
    assert.ok(at !== -1, `${name} has no Trusted Types line`);
    assert.ok(at < html.indexOf("</head>"), `${name}: the line must be in <head>`);
    // The browser applies it only to what comes after it.
    assert.doesNotMatch(html.slice(0, at), /<script|<link|<style|<body/i, `${name}: the line comes too late`);
  }
});

test("only the token is stored", () => {
  for (const name of files.filter((file) => file.endsWith(".js"))) {
    const code = read(name);
    assert.doesNotMatch(code, /chrome\.storage|sessionStorage|indexedDB|caches\.|document\.cookie/, name);
    const uses = code.match(/localStorage\.\w+\([^,)]*/g) || [];
    for (const use of uses) assert.match(use, /^localStorage\.[gs]etItem\(TOKEN_KEY$/, name);
  }
  const manifest = JSON.parse(read("manifest.json"));
  assert.deepStrictEqual(manifest.permissions, ["activeTab"]);
});

test("the policy of the extension pages is strict", () => {
  const manifest = JSON.parse(read("manifest.json"));
  assert.deepStrictEqual(manifest.content_security_policy, {
    extension_pages: "default-src 'none'; script-src 'self'; style-src 'self'; " +
      "connect-src 'self' http://127.0.0.1:8765; object-src 'none'; base-uri 'none'; form-action 'none'; " +
      "frame-ancestors 'none'",
  });
});

test("the downloaded file: policy without scripts or network, and a fixed name", () => {
  assert.match(FILE_POLICY, /^default-src 'none'; style-src 'unsafe-inline';/);
  assert.doesNotMatch(FILE_POLICY, /script-src|connect-src|https?:/);
  assert.strictEqual(reportFileName(new Date(2026, 0, 5, 12)), "browseshield-report-2026-01-05.html");
  assert.doesNotMatch(read("report/upload.css"), /<|@import|url\(/i);   // it is put into the file
});

test("the popup links to the Audit page", () => {
  assert.match(read("popup/popup.html"), /href="\.\.\/report\/upload\.html"/);
  assert.ok(fs.existsSync(path.join(EXTENSION, "report/upload.html")));
});
