// Popup for BrowseShield AI.
// Shows the current tab's URL, the model's raw phishing probability (model.js),
// the page rules (run by the content script when asked) and the URL features.
// Phase 4 shows only the raw probability. Labels come in Phase 5.

const URL_UNAVAILABLE = "URL not available for this page";
const MODEL_UNAVAILABLE = "Model not available";
const RULES_UNAVAILABLE = "Page rules not available. Reload the page and try again.";

function addRow(table, cells, className) {
  const row = table.tBodies[0].insertRow();
  if (className) row.className = className;
  for (const text of cells) {
    // textContent (not innerHTML) so page data is shown as plain text.
    row.insertCell().textContent = text;
  }
}

function showTable(statusId, tableId, statusText) {
  const status = document.getElementById(statusId);
  status.textContent = statusText;
  status.classList.toggle("hidden", statusText === "");
  document.getElementById(tableId).classList.remove("hidden");
}

function showFeatures(url) {
  const table = document.getElementById("features-table");
  for (const [name, value] of Object.entries(extractUrlFeatures(url))) {
    addRow(table, [name, String(value)]);
  }
  showTable("features-status", "features-table", "");
}

async function showModel(url) {
  const status = document.getElementById("model-status");
  try {
    const loadStart = performance.now();
    const model = await loadModel();
    const loadMs = performance.now() - loadStart;

    const features = extractUrlFeatures(url);
    const predictStart = performance.now();
    const probability = predictProbability(model, features);
    const predictMs = performance.now() - predictStart;

    const probabilityElement = document.getElementById("model-probability");
    probabilityElement.textContent =
      `Phishing probability (raw model output): ${probability.toFixed(3)}`;
    probabilityElement.classList.remove("hidden");
    document.getElementById("model-note").classList.remove("hidden");
    status.textContent =
      `Model load ${loadMs.toFixed(1)} ms, prediction ${predictMs.toFixed(2)} ms`;
    console.log(`BrowseShield AI model load took ${loadMs.toFixed(1)} ms, ` +
      `prediction took ${predictMs.toFixed(3)} ms, probability ${probability}`);
  } catch (error) {
    console.error("BrowseShield AI model error:", error);
    status.textContent = MODEL_UNAVAILABLE;
  }
}

function countsText(counts) {
  return Object.entries(counts).map(([k, v]) => `${k}: ${v}`).join(", ");
}

async function showRules(tabId) {
  const status = document.getElementById("rules-status");
  let result;
  try {
    result = await chrome.tabs.sendMessage(tabId, { type: "BS_GET_PAGE_RULES" });
  } catch (error) {
    result = null;
  }
  if (!result || !result.rules) {
    status.textContent = RULES_UNAVAILABLE;
    return;
  }
  const table = document.getElementById("rules-table");
  for (const [name, rule] of Object.entries(result.rules)) {
    addRow(table, [name, rule.fired ? "Fired" : "Not fired", countsText(rule.counts)],
      rule.fired ? "fired" : "");
  }
  showTable("rules-status", "rules-table", `Rules took ${result.duration_ms.toFixed(2)} ms`);
}

async function init() {
  const urlElement = document.getElementById("tab-url");
  let tab;
  try {
    [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  } catch (error) {
    console.error("BrowseShield AI popup could not read the tab:", error);
  }
  if (!tab || !tab.url) {
    urlElement.textContent = URL_UNAVAILABLE;
    document.getElementById("model-status").textContent = URL_UNAVAILABLE;
    document.getElementById("features-status").textContent = URL_UNAVAILABLE;
    document.getElementById("rules-status").textContent = URL_UNAVAILABLE;
    return;
  }
  urlElement.textContent = tab.url;
  showFeatures(tab.url);
  await Promise.all([showModel(tab.url), showRules(tab.id)]);
}

init();
