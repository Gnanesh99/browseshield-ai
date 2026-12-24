// Measures what Protect adds to a page (docs/results.md, Phase 9): time and memory, with and
// without the extension. Run from the repo root with: node tests/measure_protect.js
//
// Chrome's own counters are used. All pages are made up here and served from this computer.
// The two browsers take turns, page by page, so a busy moment affects both.

const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { startBrowser, until } = require("./browser.js");

const EXTENSION = path.join(__dirname, "../extension");
const ROUNDS = Number(process.argv[2]) || 30;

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
  await until(() => browser.evaluate(session, 'location.href !== "about:blank" && document.readyState === "complete"'));
  await new Promise((resolve) => setTimeout(resolve, 150));   // time for the worker's answer
  const { metrics } = await browser.send("Performance.getMetrics", {}, session);
  const of = (name) => metrics.find((metric) => metric.name === name).value;
  const load = await browser.evaluate(session, "performance.getEntriesByType('navigation')[0].loadEventEnd");
  await browser.send("Target.closeTarget", { targetId });
  return { load, task: of("TaskDuration") * 1000, script: of("ScriptDuration") * 1000, heap: of("JSHeapUsedSize") / 1048576 };
}

async function workerSession(browser, id) {
  const found = await until(async () => (await browser.send("Target.getTargets")).targetInfos
    .find((info) => info.type === "service_worker" && info.url.includes(id)));
  return browser.attach(found.targetId);
}

async function main() {
  const server = http.createServer((request, response) => {
    response.setHeader("Content-Type", "text/html; charset=utf-8");
    response.end(`<!DOCTYPE html>${Object.values(PAGES)[Number(request.url.slice(1))] || ""}`);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const plain = await startBrowser();
  const extended = await startBrowser();
  try {
    const { product } = await plain.send("Browser.getVersion");
    console.log(`${product}, ${process.platform}, ${os.cpus().length} processors, ${ROUNDS} rounds. Middle value (95% are below).`);
    const { id } = await extended.send("Extensions.loadUnpacked", { path: EXTENSION });

    const worker = await workerSession(extended, id);
    const cold = await extended.evaluate(worker, `(async () => {
      const start = performance.now(); await getModel(); return performance.now() - start; })()`);
    const each = await extended.evaluate(worker, `(async () => {
      const model = await getModel();
      const start = performance.now();   // Chrome's clock is too coarse for a single address
      for (let i = 0; i < 1000; i++) {
        predictProbability(model, extractUrlFeatures("https://login.example" + i + ".com/a/b?c=" + i));
      }
      return (performance.now() - start) / 1000; })()`);
    const { usedSize } = await extended.send("Runtime.getHeapUsage", {}, worker);
    console.log(`Load the model once: ${cold.toFixed(1)} ms. Score one address: ${each.toFixed(3)} ms (average of 1,000). ` +
      `Service worker memory with the model: ${(usedSize / 1048576).toFixed(1)} MB (JavaScript heap)`);

    for (const [number, name] of Object.keys(PAGES).entries()) {
      const url = `http://127.0.0.1:${server.address().port}/${number}`;
      const runs = { without: [], with: [] };
      for (let round = 0; round <= ROUNDS; round++) {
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
    await Promise.all([plain.close(), extended.close()]);
    server.close();
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
