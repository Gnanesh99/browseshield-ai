// Content script for BrowseShield AI.
// Runs the page rules (rules.js) only when the popup asks, so forms and links
// added after page load are included. Nothing runs on the page until then.

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || message.type !== "BS_GET_PAGE_RULES") return false;
  const result = runPageRules(document, window.location.href);
  console.log(`BrowseShield AI page rules took ${result.duration_ms.toFixed(2)} ms`);
  sendResponse(result);
  return false;
});
