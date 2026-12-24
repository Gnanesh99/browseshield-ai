// Parity tests for extension/model.js (PRD Phase 4).
// Run from the repo root with: node --test tests/model.test.js
// Uses only Node's built-in test runner. No network calls.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { extractUrlFeatures } = require("../extension/features.js");
const { checkModel, predictProbability } = require("../extension/model.js");

const ROOT = path.join(__dirname, "..");
const TOLERANCE = 1e-9;

const model = JSON.parse(
  fs.readFileSync(path.join(ROOT, "extension", "model", "model.json"), "utf8"));
const fixture = JSON.parse(
  fs.readFileSync(path.join(__dirname, "fixtures", "model_parity.json"), "utf8"));

test("model file passes the shape checks", () => {
  checkModel(model);
  assert.strictEqual(model.trees.length, 100);
});

test("model feature order matches features.js", () => {
  const names = Object.keys(extractUrlFeatures("https://example.com/"));
  assert.deepStrictEqual(model.feature_names, names);
});

test("fixture has 50 URLs, 25 per class", () => {
  assert.strictEqual(fixture.cases.length, 50);
  assert.strictEqual(fixture.cases.filter((c) => c.label === 1).length, 25);
});

for (const [i, c] of fixture.cases.entries()) {
  test(`parity ${i + 1}: ${c.url.slice(0, 60)}`, () => {
    const features = extractUrlFeatures(c.url);
    assert.deepStrictEqual(features, c.features, "JS features differ from Python features");
    const p = predictProbability(model, features);
    assert.ok(Math.abs(p - c.sklearn_probability) <= TOLERANCE,
      `model.js ${p} vs scikit-learn ${c.sklearn_probability}`);
    assert.strictEqual(p >= 0.5, c.sklearn_probability >= 0.5);
  });
}

test("rejects features in the wrong order", () => {
  const features = extractUrlFeatures("https://example.com/");
  const [first, ...rest] = Object.keys(features);
  const reordered = Object.fromEntries([...rest, first].map((k) => [k, features[k]]));
  assert.throws(() => predictProbability(model, reordered), /feature_names/);
});

// Full check on every exported test URL (written by ml/export_model.py into the
// gitignored ml/data/processed/). Skipped when that file is absent, e.g. in a fresh clone.
const checkPath = path.join(ROOT, "ml", "data", "processed", "model_parity_full.json");
test("parity on all exported test URLs (local data only)",
  { skip: !fs.existsSync(checkPath) && "ml/data/processed/model_parity_full.json not present" },
  () => {
    const full = JSON.parse(fs.readFileSync(checkPath, "utf8"));
    let maxDiff = 0;
    for (const c of full.cases) {
      const p = predictProbability(model, extractUrlFeatures(c.url));
      maxDiff = Math.max(maxDiff, Math.abs(p - c.sklearn_probability));
      assert.strictEqual(p >= 0.5, c.sklearn_probability >= 0.5, c.url);
    }
    assert.ok(maxDiff <= TOLERANCE, `max difference ${maxDiff}`);
    assert.strictEqual(full.cases.length, full.urls);
    console.log(`checked ${full.cases.length} test URLs, max difference ${maxDiff}`);
  });
