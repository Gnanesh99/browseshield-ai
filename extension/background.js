// Service worker for BrowseShield AI.
// Phase 1: only confirms that the service worker runs.

chrome.runtime.onInstalled.addListener((details) => {
  console.log("BrowseShield AI service worker installed. Reason:", details.reason);
});
