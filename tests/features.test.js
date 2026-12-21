// Tests for extension/features.js. Run from the repo root with: node --test tests/
// Uses only Node's built-in test runner. No network calls.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const {
  extractUrlFeatures, parseUrl, siteDomain, isIpHost, TWO_LEVEL_PUBLIC_SUFFIXES,
} = require("../extension/features.js");

const fixture = JSON.parse(
  fs.readFileSync(path.join(__dirname, "fixtures", "url_cases.json"), "utf8"));

test("fixture has at least 10 URLs", () => {
  assert.ok(fixture.cases.length >= 10);
});

for (const c of fixture.cases) {
  test(`features: ${c.name}`, () => {
    const actual = extractUrlFeatures(c.url);
    assert.deepStrictEqual(Object.keys(actual), fixture.feature_names);
    assert.deepStrictEqual(actual, c.expected);
  });
}

test("every feature value is a number", () => {
  for (const c of fixture.cases) {
    for (const value of Object.values(extractUrlFeatures(c.url))) {
      assert.strictEqual(typeof value, "number");
    }
  }
});

test("parseUrl splits user info, host and port", () => {
  const p = parseUrl("https://user:pass@Shop.Example.com:8443/a/b?x=1#frag");
  assert.deepStrictEqual(
    { userinfo: p.userinfo, host: p.host, port: p.port, path: p.path, query: p.query, fragment: p.fragment },
    { userinfo: "user:pass", host: "Shop.Example.com", port: "8443", path: "/a/b", query: "x=1", fragment: "frag" });
});

test("siteDomain uses the two-level public suffix list", () => {
  assert.strictEqual(siteDomain("www.example.co.uk"), "example.co.uk");
  assert.strictEqual(siteDomain("mail.service.example.co.in"), "example.co.in");
  assert.strictEqual(siteDomain("login.example.com"), "example.com");
  assert.strictEqual(siteDomain("WWW.Example.COM"), "example.com");
  assert.strictEqual(siteDomain("co.uk"), "co.uk");
  assert.strictEqual(siteDomain("192.168.1.10"), "192.168.1.10");
  assert.strictEqual(siteDomain("localhost"), "localhost");
});

test("isIpHost accepts only valid IPv4 and bracketed IPv6", () => {
  assert.strictEqual(isIpHost("10.0.0.1"), true);
  assert.strictEqual(isIpHost("[::1]"), true);
  assert.strictEqual(isIpHost("256.1.1.1"), false);
  assert.strictEqual(isIpHost("1.2.3"), false);
  assert.strictEqual(isIpHost("example.com"), false);
});

test("public suffix list has no duplicates and only two-label entries", () => {
  assert.strictEqual(new Set(TWO_LEVEL_PUBLIC_SUFFIXES).size, TWO_LEVEL_PUBLIC_SUFFIXES.length);
  for (const s of TWO_LEVEL_PUBLIC_SUFFIXES) assert.match(s, /^[a-z]+\.[a-z]+$/);
});
