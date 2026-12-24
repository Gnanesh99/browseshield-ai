// Tests for extension/brand.js. Run from the repo root with: node --test tests/brand.test.js
// Uses only Node's built-in test runner. No network calls.

const test = require("node:test");
const assert = require("node:assert");
const {
  BRANDS, editDistance, lookalikeVariants, hostTokens, checkBrandHost, findBrandMentions,
} = require("../extension/brand.js");

test("about 30 brands, each with keys, mentions and official sites", () => {
  assert.ok(BRANDS.length >= 28 && BRANDS.length <= 32, `${BRANDS.length} brands`);
  for (const b of BRANDS) {
    assert.ok(b.keys.length && b.mentions.length && b.official.length, b.name);
    for (const k of b.keys) assert.match(k, /^[a-z0-9]+$/, `${b.name} key ${k}`);
  }
});

test("edit distance", () => {
  assert.strictEqual(editDistance("paypal", "paypal"), 0);
  assert.strictEqual(editDistance("paypall", "paypal"), 1);
  assert.strictEqual(editDistance("amazom", "amazon"), 1);
  assert.strictEqual(editDistance("kitten", "sitting"), 3);
});

test("ambiguous look-alike characters are tried both ways", () => {
  const v = lookalikeVariants("1i1y");
  assert.ok(v.includes("lily") && v.includes("iily") && v.includes("1i1y"));
  assert.ok(lookalikeVariants("rnicrosoft").includes("microsoft"));
});

test("host tokens skip the public suffix and split hyphens", () => {
  assert.deepStrictEqual(hostTokens("mail.pay-pal.co.uk").sort(),
    ["mail", "pal", "pay", "pay-pal", "paypal"].sort());
});

const LOOKALIKES = [
  ["https://paypa1.com/signin", "PayPal", "lookalike"],
  ["https://g00gle.com/", "Google", "lookalike"],
  ["https://rnicrosoft.com/", "Microsoft", "lookalike"],
  ["https://arnazon.in/", "Amazon", "lookalike"],
  ["https://faceb00k.com/", "Facebook", "lookalike"],
  ["https://1nstagram.com/", "Instagram", "lookalike"],   // 1 read as i
  ["https://paypall.com/", "PayPal", "lookalike"],        // edit distance 1
  ["https://netf1ix-billing.com/", "Netflix", "lookalike"], // 1 read as l
  ["https://paypal-login-verify.com/", "PayPal", "exact"],
  ["https://secure-netflix-account.xyz/", "Netflix", "exact"],
  ["https://appleid.apple.com.verify-id.net/", "Apple", "exact"],
  ["https://mail.8724319-coinbase.com/", "Coinbase", "exact"],
  ["https://coinbaselogin.web.app/", "Coinbase", "contains"],
];
for (const [url, brand, kind] of LOOKALIKES) {
  test(`fires: ${url}`, () => {
    const r = checkBrandHost(url);
    assert.ok(r.fired);
    const m = r.matches.find((x) => x.brand === brand);
    assert.ok(m, JSON.stringify(r.matches));
    assert.strictEqual(m.kind, kind);
  });
}

const CONTROLS = [
  "https://www.paypal.com/signin",
  "https://www.google.co.in/search?q=x",
  "https://books.google.us/books?id=1",
  "https://login.microsoftonline.com/",
  "https://s3.amazonaws.com/bucket/file",
  "https://www.amazon.in/",
  "https://appleid.apple.com/",
  "https://apply.com/",        // 1 edit from apple, short brand: no fuzzy match
  "https://stream.com/",
  "https://abode.com/",
  "https://chose.com/",
  "https://cloud.vast.ai/",    // "cloud" vs. "icloud"
  "https://www.paypay-bank.co.jp/",  // PayPay, a different company
  "https://example.com/",
  "http://192.168.1.10/login",
];
for (const url of CONTROLS) {
  test(`does not fire: ${url}`, () => {
    const r = checkBrandHost(url);
    assert.strictEqual(r.fired, false, JSON.stringify(r.matches));
  });
}

test("brand mentions: wrong site fires, official site does not", () => {
  assert.deepStrictEqual(findBrandMentions("Log in to your PayPal account", "evil.example"), ["PayPal"]);
  assert.deepStrictEqual(findBrandMentions("Log in to your PayPal account", "paypal.com"), []);
  assert.deepStrictEqual(findBrandMentions("Sign in - Microsoft Outlook", "outlook.com"), []);
  assert.deepStrictEqual(findBrandMentions("Recipes and cooking tips", "evil.example"), []);
  // whole words only
  assert.deepStrictEqual(findBrandMentions("paypalish words", "evil.example"), []);
});
