// Random Forest inference for BrowseShield AI (PRD Phase 4).
// Reads extension/model/model.json, written by ml/export_model.py, and returns the
// probability of phishing for one set of URL features (from features.js).
//
// No network calls: the model file is part of the installed extension package.
// Only extension pages (the popup) and the service worker read it. It is not listed in
// web_accessible_resources, so web pages and content scripts cannot fetch it.

const MODEL_PATH = "model/model.json";

// Load and parse the model file from inside the extension. Browser only.
async function loadModel() {
  const response = await fetch(chrome.runtime.getURL(MODEL_PATH));
  if (!response.ok) {
    throw new Error(`Could not read ${MODEL_PATH}: HTTP ${response.status}`);
  }
  const model = await response.json();
  checkModel(model);
  return model;
}

// Basic shape checks so a broken or mismatched file fails loudly instead of scoring wrongly.
function checkModel(model) {
  if (model.format_version !== 1) {
    throw new Error(`Unsupported model format_version: ${model.format_version}`);
  }
  if (!Array.isArray(model.trees) || model.trees.length === 0) {
    throw new Error("Model has no trees");
  }
  if (model.trees.length !== model.n_trees) {
    throw new Error(`Model says ${model.n_trees} trees but has ${model.trees.length}`);
  }
}

// features: the object from extractUrlFeatures(). Its keys must be the model's
// feature_names, in the same order, or this throws.
// Returns the average over all trees of the leaf's phishing probability (0 to 1).
function predictProbability(model, features) {
  const names = Object.keys(features);
  if (names.length !== model.feature_names.length ||
      names.some((name, i) => name !== model.feature_names[i])) {
    throw new Error("URL features do not match the model's feature_names");
  }
  const x = names.map((name) => features[name]);

  let total = 0;
  for (const tree of model.trees) {
    let node = 0;
    while (tree.left[node] !== -1) {
      // Same rule as scikit-learn: go left if x[feature] <= threshold.
      node = x[tree.feature[node]] <= tree.threshold[node] ? tree.left[node] : tree.right[node];
    }
    total += tree.p[node];
  }
  return total / model.trees.length;
}

// Lets Node's test runner load this file. Ignored in the browser.
if (typeof module !== "undefined" && module.exports) {
  module.exports = { MODEL_PATH, loadModel, checkModel, predictProbability };
}
