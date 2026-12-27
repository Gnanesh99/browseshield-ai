// Tests for the status line on the Audit page. Run from the repo root with: node --test
// Uses only Node's built-in test runner. No network calls: the answers are made here.

const test = require("node:test");
const assert = require("node:assert");
const { SERVICE_STATUS, STATUS_URL, serviceStatus } = require("../extension/report/service_status.js");

const answer = (body) => async () => ({ json: async () => JSON.parse(body) });

test("a refusal of our service means that it is running", async () => {
  for (const code of ["forbidden", "bad_token"]) {
    const body = JSON.stringify({ status: "error", code, message: "refused" });
    assert.strictEqual(await serviceStatus(answer(body)), "running");
  }
});

test("no answer means not running", async () => {
  assert.strictEqual(await serviceStatus(async () => { throw new TypeError("refused"); }), "stopped");
});

test("another program is not taken for our service, and its text is never shown", async () => {
  for (const body of ["<h1>hello</h1>", "null", "[]", "{}", '{"status":"ok"}', '{"status":"error","code":"<b>x</b>"}']) {
    assert.strictEqual(await serviceStatus(answer(body)), "other", body);
  }
});

test("the question goes to this computer only and has no token", async () => {
  const calls = [];
  await serviceStatus(async (...args) => { calls.push(args); throw new TypeError(); });
  assert.strictEqual(calls.length, 1);
  const [address, options] = calls[0];
  assert.strictEqual(address, STATUS_URL);
  assert.strictEqual(new URL(address).host, "127.0.0.1:8765");
  assert.deepStrictEqual(Object.keys(options).sort(), ["cache", "signal"]);
});

test("the texts of the page", () => {
  assert.strictEqual(SERVICE_STATUS.running, "Service running");
  assert.strictEqual(SERVICE_STATUS.stopped, "Service not running");
  assert.match(SERVICE_STATUS.other, /^Service not running\./);
});
