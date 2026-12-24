// Starts an installed Chrome or Chromium with the extension, for service_worker.test.js and
// measure_protect.js. Uses only Node's built-in modules.

const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const WAIT_MS = 15_000;
const ANSWER_MS = 30_000;   // the longest wait for one answer of the browser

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
  constructor(file, profile, options) {
    this.waiting = new Map();
    this.lastId = 0;
    this.problem = null;
    const root = process.getuid && process.getuid() === 0;   // Chrome's sandbox refuses root
    this.process = spawn(file, [
      "--headless=new", "--remote-debugging-pipe", "--enable-unsafe-extension-debugging",
      `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check",
      "--disable-background-networking", "--disable-component-update", ...(root ? ["--no-sandbox"] : []),
      ...options,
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

  receive({ id, result, error, method, params, sessionId }) {
    // Chrome never answers a question to something that is gone, such as a stopped service worker.
    // It reports a stopped worker as "crashed".
    if (method === "Target.detachedFromTarget" || method === "Inspector.targetCrashed") {
      const gone = sessionId || params.sessionId;
      for (const [waitingId, caller] of this.waiting) {
        if (caller.sessionId !== gone) continue;
        this.waiting.delete(waitingId);
        caller.reject(new Error(`${caller.method}: the page or worker was stopped before it answered`));
      }
    }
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
      const timer = setTimeout(() => {
        this.waiting.delete(id);
        reject(new Error(`${method}: no answer from the browser after ${ANSWER_MS / 1000} seconds`));
      }, ANSWER_MS);
      const done = (finish) => (value) => { clearTimeout(timer); finish(value); };
      this.waiting.set(id, { resolve: done(resolve), reject: done(reject), method, sessionId });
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

// Stops the browser and every process it started.
function stopNow(browser) {
  if (browser.process.exitCode !== null || !browser.process.pid) return;
  if (process.platform === "win32") {
    spawnSync("taskkill", ["/F", "/T", "/PID", String(browser.process.pid)], { stdio: "ignore" });
  }
  browser.process.kill("SIGKILL");
}

// A browser with a new empty profile. close() also deletes the profile.
async function startBrowser(options = []) {
  const file = findBrowser();
  if (!file) throw new Error("Chrome was not found. Set BROWSESHIELD_CHROME to the full path of chrome.exe.");
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "browseshield-test-"));
  const browser = new Browser(file, profile, options);
  browser.close = async () => {
    browser.send("Browser.close").catch(() => {});
    const timer = setTimeout(() => stopNow(browser), 5_000);
    await browser.closed;
    clearTimeout(timer);
    fs.rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  };
  return browser;
}

module.exports = { startBrowser, until };
