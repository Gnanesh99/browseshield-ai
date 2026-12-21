// Popup for BrowseShield AI.
// Phase 1: shows the URL of the current tab.

const URL_UNAVAILABLE = "URL not available for this page";

async function showCurrentTabUrl() {
  const urlElement = document.getElementById("tab-url");
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    // textContent (not innerHTML) so the URL is shown as plain text.
    urlElement.textContent = tab && tab.url ? tab.url : URL_UNAVAILABLE;
  } catch (error) {
    console.error("BrowseShield AI popup could not read the tab:", error);
    urlElement.textContent = URL_UNAVAILABLE;
  }
}

showCurrentTabUrl();
