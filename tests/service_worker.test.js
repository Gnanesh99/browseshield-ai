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
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { startBrowser, until } = require("./browser.js");

const EXTENSION = path.resolve(process.env.BROWSESHIELD_EXTENSION || path.join(__dirname, "../extension"));
const DEMO = path.join(__dirname, "warning_demo.html");

// Ways a page can try to switch the warning off without any script (Phase 9 security review).
// A form or the document gives a field named "x" back as its own property x, so a field can
// replace a built-in method.
const HOSTILE = {
  "an element with the banner's old id": '<div id="browseshield-ai-warning"></div>',
  "page CSS that hides the banner": `<style>html > div { display: none !important; opacity: 0 !important;
    visibility: hidden !important; pointer-events: none !important; transform: scale(0) !important; }</style>`,
  "a form with fields named like DOM methods": `<form action="https://evil.example/"><input type="password">
    ${["getAttribute", "querySelectorAll", "textContent", "closest", "parentElement"]
    .map((name) => `<input name="${name}">`).join("")}</form>`,
  "images named like document methods": ["querySelector", "querySelectorAll", "title", "defaultView", "createElement",
    "documentElement", "addEventListener"].map((name) => `<img name="${name}" alt="">`).join(""),
};

let browser;
let server;
let extensionId;

before(async () => {
  server = http.createServer((request, response) => {
    response.setHeader("Content-Type", "text/html; charset=utf-8");
    const attack = HOSTILE[decodeURIComponent(request.url.slice(1))] || "";
    response.end(fs.readFileSync(DEMO, "utf8").replace("</body>", () => `${attack}</body>`));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  browser = await startBrowser();
  extensionId = (await browser.send("Extensions.loadUnpacked", { path: EXTENSION })).id;
}, { timeout: 60_000 });

after(async () => {
  if (server) server.close();
  if (browser) await browser.close();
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

// Opens a page and returns the text of the banner, or undefined. Also says if it can be seen.
async function bannerOn(page) {
  const { targetId } = await browser.send("Target.createTarget",
    { url: `http://127.0.0.1:${server.address().port}/${encodeURIComponent(page)}` });
  const session = await browser.attach(targetId);
  const found = await until(async () => {
    // pierce: the banner is in a closed shadow root, which page scripts cannot read
    const { root } = await browser.send("DOM.getDocument", { depth: -1, pierce: true }, session);
    const all = (node) => [node, ...[...(node.children || []), ...(node.shadowRoots || [])].flatMap(all)];
    const texts = (node) => all(node).map((item) => item.nodeValue).filter(Boolean).join(" | ");
    const host = all(root).find((node) => (node.shadowRoots || []).some((shadow) => /BrowseShield AI:/.test(texts(shadow))));
    return host && { text: texts(host), id: host.backendNodeId };
  });
  if (!found) return undefined;
  const { object } = await browser.send("DOM.resolveNode", { backendNodeId: found.id }, session);
  const { result } = await browser.send("Runtime.callFunctionOn", { objectId: object.objectId, returnByValue: true,
    functionDeclaration: `function () {
      const style = getComputedStyle(this);
      return Document.prototype.elementFromPoint.call(document, 30, 15) === this && style.opacity === "1"
        && style.visibility === "visible" && style.transform === "none";
    }` }, session);
  return { text: found.text, visible: result.value };
}

test("the fake login page gets the High Risk banner", { timeout: 40_000 }, async () => {
  const banner = await bannerOn("");
  assert.ok(banner, "No banner: the service worker did not answer the page.");
  assert.match(banner.text, /BrowseShield AI: High Risk/);
  assert.match(banner.text, /PayPal/);
  assert.ok(banner.visible);
});

for (const name of Object.keys(HOSTILE)) {
  test(`the banner still appears on a page with ${name}`, { timeout: 40_000 }, async () => {
    const banner = await bannerOn(name);
    assert.ok(banner, "No banner");
    assert.match(banner.text, /BrowseShield AI: High Risk/);
    assert.ok(banner.visible, "The banner is in the page but cannot be seen");
  });
}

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
