// Service worker for BrowseShield AI.
// Scores pages for the on-page warning (PRD P7). The content script sends the page
// rules only when the page has a password field; this worker adds the model
// probability and runs scorer.js. No network calls: model.json is read from the
// installed extension. The model is kept in memory while the worker is awake.

importScripts("features.js", "brand.js", "model.js", "scorer.js");

let modelPromise = null;

function getModel() {
  if (!modelPromise) {
    modelPromise = loadModel().catch((error) => {
      modelPromise = null;   // try again next time
      throw error;
    });
  }
  return modelPromise;
}

chrome.runtime.onInstalled.addListener((details) => {
  console.log("BrowseShield AI service worker installed. Reason:", details.reason);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || message.type !== "BS_SCORE_PAGE") return false;
  // Only our own content script in a tab's top frame. The URL comes from Chrome
  // (sender.url), not from the message.
  if (sender.id !== chrome.runtime.id || !sender.tab || sender.frameId !== 0 || !sender.url) {
    return false;
  }
  (async () => {
    let probability = null;
    try {
      probability = predictProbability(await getModel(), extractUrlFeatures(sender.url));
    } catch (error) {
      console.error("BrowseShield AI model error:", error);
    }
    sendResponse(scoreRisk(probability, message.rules));
  })();
  return true;   // the response is sent asynchronously
});
