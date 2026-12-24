// Measures what Protect adds to a page (docs/results.md, Phase 9): time and memory, with and
// without the extension. Run from the repo root with: node tests/measure_protect.js
//
// Chrome's own counters are used. All pages are made up here and served from this computer.
// The two browsers take turns, page by page, so a busy moment affects both.
//
// It says what it is doing. If Chrome does not answer, it stops with an error that names the step.
// At the end, after an error and after Ctrl+C it closes its browsers and deletes their profiles.

const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { startBrowser, until } = require("./browser.js");

const EXTENSION = path.join(__dirname, "../extension");
const ROUNDS = Number(process.argv[2]) || 30;
const LIMIT_MS = 10 * 60_000;   // for the whole run

const started = Date.now();
let step = "start";
function progress(text) {
  step = text;
  console.error(`[${((Date.now() - started) / 1000).toFixed(0).padStart(4)} s] ${text}`);
}

const links = (count) => Array.from({ length: count }, (_, i) =>
  `<p>Text ${i} <a href="https://site${i % 50}.example/page/${i}">link ${i}</a></p>`).join("\n");
const LOGIN = '<form action="/login"><input name="user"><input type="password"><button>Log in</button></form>';
const PAGES = {
  "small page, no password field": `<title>Small</title><h1>Hello</h1>${links(10)}`,
  "large page (5,000 links), no password field": `<title>Large</title><h1>Hello</h1>${links(5000)}`,
  "small login page": `<title>Log in</title><h1>Log in</h1>${LOGIN}${links(10)}`,
  "large login page (5,000 links)": `<title>Log in</title><h1>Log in</h1>${LOGIN}${links(5000)}`,
};

const middle = (values) => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)];
const high = (values) => [...values].sort((a, b) => a - b)[Math.ceil(values.length * 0.95) - 1];
const show = (values, digits = 1) => `${middle(values).toFixed(digits)} (95%: ${high(values).toFixed(digits)})`;

async function visit(browser, url) {
  const { targetId } = await browser.send("Target.createTarget", { url: "about:blank" });
  const session = await browser.attach(targetId);
  await browser.send("Performance.enable", {}, session);
  await browser.send("Page.enable", {}, session);
  await browser.send("Page.navigate", { url }, session);
  const loaded = await until(() => browser.evaluate(session, 'location.href !== "about:blank" && document.readyState === "complete"'));
  if (!loaded) throw new Error("The page did not finish loading within 15 seconds");
  await new Promise((resolve) => setTimeout(resolve, 150));   // time for the worker's answer
  const { metrics } = await browser.send("Performance.getMetrics", {}, session);
  const of = (name) => metrics.find((metric) => metric.name === name).value;
  const load = await browser.evaluate(session, "performance.getEntriesByType('navigation')[0].loadEventEnd");
  await browser.send("Target.closeTarget", { targetId });
  return { load, task: of("TaskDuration") * 1000, script: of("ScriptDuration") * 1000, heap: of("JSHeapUsedSize") / 1048576 };
}

// Chrome can stop a new worker and start it again, so wait until it says that it is active.
async function workerSession(browser, id) {
  let last = "not listed by Chrome";
  const session = await until(async () => {
    const target = (await browser.send("Target.getTargets")).targetInfos
      .find((info) => info.type === "service_worker" && info.url.includes(id));
    if (!target) return false;
    try {
      const found = await browser.attach(target.targetId);
      last = await browser.evaluate(found, '[self.serviceWorker.state, typeof getModel, typeof extractUrlFeatures].join(" ")');
      return last === "activated function function" && found;
    } catch (error) {
      last = error.message;
      return false;
    }
  });
  if (!session) throw new Error(`The service worker is not ready: ${last}`);
  return session;
}

async function measureWorker(browser, id) {
  progress("Service worker: wait until it is active");
  const worker = await workerSession(browser, id);
  progress("Service worker: load the model");
  const cold = await browser.evaluate(worker, `(async () => {
    const start = performance.now(); await getModel(); return performance.now() - start; })()`);
  progress("Service worker: score 1,000 addresses");
  const each = await browser.evaluate(worker, `(async () => {
    const model = await getModel();
    const start = performance.now();   // Chrome's clock is too coarse for a single address
    for (let i = 0; i < 1000; i++) {
      predictProbability(model, extractUrlFeatures("https://login.example" + i + ".com/a/b?c=" + i));
    }
    return (performance.now() - start) / 1000; })()`);
  progress("Service worker: read its memory");
  const { usedSize } = await browser.send("Runtime.getHeapUsage", {}, worker);
  console.log(`Load the model once: ${cold.toFixed(1)} ms. Score one address: ${each.toFixed(3)} ms (average of 1,000). ` +
    `Service worker memory with the model: ${(usedSize / 1048576).toFixed(1)} MB (JavaScript heap)`);
}

async function main() {
  const server = http.createServer((request, response) => {
    response.setHeader("Content-Type", "text/html; charset=utf-8");
    response.end(`<!DOCTYPE html>${Object.values(PAGES)[Number(request.url.slice(1))] || ""}`);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const browsers = [];
  const closeAll = async () => {
    server.closeAllConnections();
    server.close();
    await Promise.all(browsers.map((browser) => browser.close()));
  };
  const giveUp = async (reason) => {
    console.error(`STOPPED: ${reason}. Last step: ${step}. Closing the browsers.`);
    await closeAll().catch((error) => console.error("Cleanup failed:", error.message));
    process.exit(1);
  };
  const timer = setTimeout(giveUp, LIMIT_MS, `the run took longer than ${LIMIT_MS / 60_000} minutes`);
  process.once("SIGINT", () => giveUp("Ctrl+C"));
  try {
    progress("Start two browsers");
    browsers.push(await startBrowser());
    browsers.push(await startBrowser());
    const [plain, extended] = browsers;
    const { product } = await plain.send("Browser.getVersion");
    console.log(`${product}, ${process.platform}, ${os.cpus().length} processors, ${ROUNDS} rounds. Middle value (95% are below).`);
    progress("Load the extension");
    const { id } = await extended.send("Extensions.loadUnpacked", { path: EXTENSION });

    for (let attempt = 1; ; attempt++) {
      try {
        await measureWorker(extended, id);
        break;
      } catch (error) {
        progress(`Service worker, attempt ${attempt} failed at "${step}": ${error.message}`);
        if (attempt === 3) {
          console.log("Service worker: NOT MEASURED, see the errors above.");
          break;   // the pages can still be measured
        }
      }
    }

    for (const [number, name] of Object.keys(PAGES).entries()) {
      const url = `http://127.0.0.1:${server.address().port}/${number}`;
      const runs = { without: [], with: [] };
      for (let round = 0; round <= ROUNDS; round++) {
        if (round % 10 === 0) progress(`Page ${number + 1} of ${Object.keys(PAGES).length}, "${name}": round ${round} of ${ROUNDS}`);
        const order = [["without", plain], ["with", extended]];
        if (round % 2) order.reverse();
        for (const [kind, browser] of order) {
          const result = await visit(browser, url);
          if (round > 0) runs[kind].push(result);   // the first round only warms up
        }
      }
      console.log(`\n${name}`);
      for (const [key, unit, label] of [["load", "ms", "page load"], ["task", "ms", "main thread work"],
        ["script", "ms", "JavaScript"], ["heap", "MB", "JavaScript memory"]]) {
        const [without, withIt] = [runs.without, runs.with].map((list) => list.map((run) => run[key]));
        console.log(`  ${label.padEnd(18)} without ${show(without)}  with ${show(withIt)}  ` +
          `difference ${(middle(withIt) - middle(without)).toFixed(1)} ${unit}`);
      }
    }
  } finally {
    clearTimeout(timer);
    await closeAll();
    progress("Finished, browsers closed and profiles deleted");
  }
}

main().catch((error) => {
  console.error(`FAILED: ${error.message}. Last step: ${step}`);
  process.exit(1);
});
