// Tests for extension/scorer.js. Run from the repo root with: node --test tests/scorer.test.js
// Uses only Node's built-in test runner. No network calls.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const {
  MODEL_HIGH, MODEL_MEDIUM, LEVEL_TEXT, NOT_A_GUARANTEE, scoreRisk,
} = require("../extension/scorer.js");

const on = (extra = {}) => ({ fired: true, counts: {}, ...extra });
const lookalike = on({ matches: [{ brand: "PayPal", token: "paypa1", kind: "lookalike" }] });

test("nothing fired, low score: lowest level", () => {
  const r = scoreRisk(0.1, {});
  assert.strictEqual(r.level, "low");
  assert.strictEqual(r.text, "No significant threat detected");
  assert.deepStrictEqual(r.reasons, []);
});

test("the model alone can never give High Risk", () => {
  for (const p of [MODEL_MEDIUM, MODEL_HIGH, 0.99, 1]) {
    assert.notStrictEqual(scoreRisk(p, {}).level, "high");
  }
  assert.strictEqual(scoreRisk(1, {}).level, "suspicious");
  assert.strictEqual(scoreRisk(MODEL_HIGH - 0.001, {}).level, "low");
});

test("model medium needs a weak sign for Suspicious", () => {
  assert.strictEqual(scoreRisk(MODEL_MEDIUM, {}).level, "low");
  assert.strictEqual(scoreRisk(MODEL_MEDIUM, { hidden_iframe: on() }).level, "suspicious");
  assert.strictEqual(scoreRisk(0.2, { hidden_iframe: on() }).level, "low");
});

test("one strong sign: Suspicious; with model medium: High Risk", () => {
  assert.strictEqual(scoreRisk(0.2, { brand_lookalike: lookalike }).level, "suspicious");
  assert.strictEqual(scoreRisk(MODEL_MEDIUM, { brand_lookalike: lookalike }).level, "high");
});

test("two strong signs: High Risk even with a low score", () => {
  const rules = { password_field: on(), brand_lookalike: lookalike, form_cross_domain: on() };
  assert.strictEqual(scoreRisk(0.05, rules).level, "high");
});

test("password field turns cross-site form, IP host and brand mention into strong signs", () => {
  for (const name of ["form_cross_domain", "ip_host"]) {
    assert.strictEqual(scoreRisk(0.1, { [name]: on() }).strong, 0);
    assert.strictEqual(scoreRisk(0.1, { [name]: on(), password_field: on() }).strong, 1);
  }
  const brand = on({ brands: ["PayPal"] });
  assert.strictEqual(scoreRisk(0.1, { brand_content: brand }).level, "low");
  assert.strictEqual(scoreRisk(0.1, { brand_content: brand, password_field: on() }).level, "suspicious");
});

test("a password field alone is shown but does not raise the level", () => {
  const r = scoreRisk(0.1, { password_field: on() });
  assert.strictEqual(r.level, "low");
  assert.deepStrictEqual(r.reasons, ["This page asks for a password."]);
});

test("one reason line per fired indicator", () => {
  const rules = {
    password_field: on(), brand_lookalike: lookalike, form_cross_domain: on(),
    hidden_iframe: on(), many_external_links: on(),
  };
  const r = scoreRisk(0.95, rules);
  assert.strictEqual(r.reasons.length, 6);   // 2 strong + model + 2 weak + password
  assert.match(r.reasons[0], /looks like PayPal \("paypa1"\)/);
});

test("missing model: rules still work and a line says so", () => {
  const r = scoreRisk(null, { brand_lookalike: lookalike });
  assert.strictEqual(r.level, "suspicious");
  assert.ok(r.reasons.some((x) => x.includes("not available")));
});

// Wording rule (PRD P8): no fixed text may use "safe" or "secure".
const WORDS = /\b(safe|safely|safety|secure|secured|security)\b/i;
test("no level text, reason line, note or banner text says safe or secure", () => {
  const texts = [...Object.values(LEVEL_TEXT), NOT_A_GUARANTEE];
  const all = {
    password_field: on(), brand_lookalike: lookalike, brand_content: on({ brands: ["Google"] }),
    form_cross_domain: on(), ip_host: on(), hidden_iframe: on(), many_external_links: on(),
  };
  for (const p of [null, 0.1, MODEL_MEDIUM, MODEL_HIGH]) {
    texts.push(...scoreRisk(p, all).reasons, ...scoreRisk(p, { ...all, password_field: undefined }).reasons);
  }
  const exact = on({ matches: [{ brand: "Netflix", token: "netflix", kind: "exact" }] });
  texts.push(...scoreRisk(0.1, { brand_lookalike: exact }).reasons);
  for (const t of texts) assert.doesNotMatch(t, WORDS, t);
});

test("popup and content script fixed strings do not say safe or secure", () => {
  for (const file of ["extension/popup/popup.html", "extension/popup/popup.js", "extension/content.js"]) {
    const src = fs.readFileSync(path.join(__dirname, "..", file), "utf8")
      .replace('http-equiv="Content-Security-Policy"', "");   // a technical name, never shown
    // check quoted strings and HTML text only, not code identifiers
    const strings = src.match(/(["'`])(?:(?!\1)[^\\]|\\.)*\1|>[^<]+</g) || [];
    for (const s of strings) assert.doesNotMatch(s, WORDS, `${file}: ${s}`);
  }
});
