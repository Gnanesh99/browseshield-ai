// Popup for BrowseShield AI.
// Shows the current tab's risk level with one reason line per indicator (scorer.js),
// the page rules (run by the content script when asked), and, under Details, the
// model's raw probability (model.js) and the URL features (features.js).

const URL_UNAVAILABLE = "URL not available for this page";
const MODEL_UNAVAILABLE = "Model not available";
const RULES_UNAVAILABLE = "Page rules not available. Reload the page and try again.";
const RISK_UNAVAILABLE = "Risk level not available. Reload the page and try again.";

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

// Returns the probability, or null if the model could not be used.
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
    status.textContent =
      `Model load ${loadMs.toFixed(1)} ms, prediction ${predictMs.toFixed(2)} ms`;
    console.log(`BrowseShield AI model load took ${loadMs.toFixed(1)} ms, ` +
      `prediction took ${predictMs.toFixed(3)} ms, probability ${probability}`);
    return probability;
  } catch (error) {
    console.error("BrowseShield AI model error:", error);
    status.textContent = MODEL_UNAVAILABLE;
    return null;
  }
}

function countsText(counts) {
  return Object.entries(counts).map(([k, v]) => `${k}: ${v}`).join(", ");
}

// Returns the rules object, or null if the content script did not answer.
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
    return null;
  }
  const table = document.getElementById("rules-table");
  for (const [name, rule] of Object.entries(result.rules)) {
    addRow(table, [name, rule.fired ? "Fired" : "Not fired", countsText(rule.counts)],
      rule.fired ? "fired" : "");
  }
  showTable("rules-status", "rules-table", `Rules took ${result.duration_ms.toFixed(2)} ms`);
  return result.rules;
}

function showRisk(probability, rules) {
  const levelElement = document.getElementById("risk-level");
  if (!rules) {
    levelElement.textContent = RISK_UNAVAILABLE;
    return;
  }
  const risk = scoreRisk(probability, rules);
  levelElement.textContent = risk.text;
  levelElement.className = `level ${risk.level}`;
  const list = document.getElementById("risk-reasons");
  for (const reason of risk.reasons) {
    const item = document.createElement("li");
    item.textContent = reason;
    list.append(item);
  }
  list.classList.toggle("hidden", risk.reasons.length === 0);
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
    for (const id of ["risk-level", "model-status", "features-status", "rules-status"]) {
      document.getElementById(id).textContent = URL_UNAVAILABLE;
    }
    return;
  }
  urlElement.textContent = tab.url;
  showFeatures(tab.url);
  const [probability, rules] = await Promise.all([showModel(tab.url), showRules(tab.id)]);
  showRisk(probability, rules);
}

init();
