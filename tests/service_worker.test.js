// Starts the real extension in a real browser and checks that its service worker runs, that
// the warning banner appears, and that Chrome refuses innerHTML on every extension page.
// Run from the repo root with: node --test tests/service_worker.test.js
//
// Uses only Node's built-in modules and an installed Chrome or Chromium, in a new empty
// profile that is deleted afterwards. If the browser is not found, set BROWSESHIELD_CHROME to
// its full path. Without a browser this test fails: skipping would hide a dead worker.
//
// A worker being listed by the browser proves nothing: Chrome also lists one whose script
// crashed. So the tests ask the worker for its state and functions, and use the banner.

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

const EXTENSION = path.resolve(process.env.BROWSESHIELD_EXTENSION || path.join(__dirname, "../extension"));
const DEMO = path.join(__dirname, "warning_demo.html");
const WAIT_MS = 15_000;

function findBrowser() {
  if (process.env.BROWSESHIELD_CHROME) return process.env.BROWSESHIELD_CHROME;
  const windows = [process.env.PROGRAMFILES, process.env["PROGRAMFILES(X86)"], process.env.LOCALAPPDATA]
    .filter(Boolean).map((folder) => path.join(folder, "Google", "Chrome", "Application", "chrome.exe"));
  const others = ["/opt/pw-browsers/chromium", "/usr/bin/google-chrome", "/usr/bin/chromium",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"];
  return (process.platform === "win32" ? windows : others).find((file) => fs.existsSync(file));
}

// Talks to the browser over a private pipe (Chrome DevTools Protocol), so no port is opened.
class Browser {
  constructor(file, profile) {
    this.waiting = new Map();
    this.lastId = 0;
    this.problem = null;
    const root = process.getuid && process.getuid() === 0;   // Chrome's sandbox refuses root
    this.process = spawn(file, [
      "--headless=new", "--remote-debugging-pipe", "--enable-unsafe-extension-debugging",
      `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check",
      "--disable-background-networking", "--disable-component-update", ...(root ? ["--no-sandbox"] : []),
    ], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
    this.closed = new Promise((resolve) => {
      this.process.once("error", (error) => { this.stop(error); resolve(); });
      this.process.once("exit", () => { this.stop(new Error("The browser closed")); resolve(); });
    });
    this.process.stdio[3].on("error", () => {});
    let rest = "";
    this.process.stdio[4].setEncoding("utf8").on("data", (data) => {
      const parts = (rest + data).split("\0");
      rest = parts.pop();
      for (const part of parts) this.receive(JSON.parse(part));
    });
  }

  stop(error) {
    this.problem = error;
    for (const { reject } of this.waiting.values()) reject(error);
    this.waiting.clear();
  }

  receive({ id, result, error }) {
    const caller = this.waiting.get(id);
    if (!caller) return;
    this.waiting.delete(id);
    if (error) caller.reject(new Error(error.message));
    else caller.resolve(result);
  }

  send(method, params = {}, sessionId = undefined) {
    if (this.problem) return Promise.reject(this.problem);
    return new Promise((resolve, reject) => {
      const id = ++this.lastId;
      this.waiting.set(id, { resolve, reject });
      this.process.stdio[3].write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
    });
  }

  async attach(targetId) {
    return (await this.send("Target.attachToTarget", { targetId, flatten: true })).sessionId;
  }

  async evaluate(session, expression) {
    const { result, exceptionDetails } = await this.send("Runtime.evaluate",
      { expression, returnByValue: true, awaitPromise: true }, session);
    if (exceptionDetails) throw new Error(exceptionDetails.text);
    return result.value;
  }
}

// Repeat `look` until it returns something, or return undefined after WAIT_MS.
async function until(look) {
  const end = Date.now() + WAIT_MS;
  while (Date.now() < end) {
    const found = await look();
    if (found) return found;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return undefined;
}

let browser;
let profile;
let server;
let extensionId;

before(async () => {
  const file = findBrowser();
  assert.ok(file, "Chrome was not found. Set BROWSESHIELD_CHROME to the full path of chrome.exe.");
  profile = fs.mkdtempSync(path.join(os.tmpdir(), "browseshield-test-"));
  server = http.createServer((request, response) => {
    response.setHeader("Content-Type", "text/html; charset=utf-8");
    response.end(fs.readFileSync(DEMO));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  browser = new Browser(file, profile);
  extensionId = (await browser.send("Extensions.loadUnpacked", { path: EXTENSION })).id;
}, { timeout: 60_000 });

after(async () => {
  if (server) server.close();
  if (browser) {
    browser.send("Browser.close").catch(() => {});
    const timer = setTimeout(() => browser.process.kill(), 5_000);
    await browser.closed;
    clearTimeout(timer);
  }
  if (profile) fs.rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}, { timeout: 30_000 });

test("the service worker starts, loads its files and listens", { timeout: 40_000 }, async () => {
  const address = `chrome-extension://${extensionId}/background.js`;
  let last = "no worker";
  const running = await until(async () => {
    const { targetInfos } = await browser.send("Target.getTargets");
    const target = targetInfos.find((info) => info.type === "service_worker" && info.url === address);
    if (!target) return false;
    try {
      const session = await browser.attach(target.targetId);
      last = await browser.evaluate(session, `[self.serviceWorker.state, typeof extractUrlFeatures, typeof loadModel,
        typeof scoreRisk, chrome.runtime.onMessage.hasListeners()].join(" ")`);
    } catch (error) {
      last = error.message;
    }
    return last === "activated function function function true";
  });
  assert.ok(running, `The service worker does not run. Last state: ${last}`);
});

test("the fake login page gets the High Risk banner", { timeout: 40_000 }, async () => {
  const { targetId } = await browser.send("Target.createTarget",
    { url: `http://127.0.0.1:${server.address().port}/` });
  const session = await browser.attach(targetId);
  const text = await until(async () => {
    // pierce: the banner is in a closed shadow root, which page scripts cannot read
    const { root } = await browser.send("DOM.getDocument", { depth: -1, pierce: true }, session);
    const all = (node) => [node, ...(node.children || []), ...(node.shadowRoots || [])]
      .flatMap((item) => (item === node ? [node] : all(item)));
    const host = all(root).find((node) => (node.attributes || []).includes("browseshield-ai-warning"));
    if (!host) return false;
    return all(host).map((node) => node.nodeValue).filter(Boolean).join(" | ");
  });
  assert.ok(text, "No banner: the service worker did not answer the page.");
  assert.match(text, /BrowseShield AI: High Risk/);
  assert.match(text, /PayPal/);
});

test("innerHTML is refused on every extension page", { timeout: 40_000 }, async () => {
  const pages = fs.readdirSync(EXTENSION, { recursive: true }).map(String)
    .filter((name) => /\.html?$/i.test(name)).map((name) => name.replaceAll("\\", "/"));
  assert.ok(pages.length >= 2);
  for (const page of pages) {
    const url = `chrome-extension://${extensionId}/${page}`;
    const { targetId } = await browser.send("Target.createTarget", { url });
    const session = await browser.attach(targetId);
    const loaded = await until(() => browser.evaluate(session,
      `location.href === ${JSON.stringify(url)} && document.readyState === "complete"`));
    assert.ok(loaded, `${page} did not load`);
    const result = await browser.evaluate(session, `(() => {
      const node = document.createElement("div");
      node.textContent = "text still works";
      try {
        node.innerHTML = "<b>x</b>";
        return "accepted";
      } catch (error) {
        return error.name + ", " + node.textContent + ", " + node.children.length;
      }
    })()`);
    assert.strictEqual(result, "TypeError, text still works, 0", page);
  }
});
