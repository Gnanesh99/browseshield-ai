// Content script for BrowseShield AI.
// 1. Runs the page rules (rules.js) when the popup asks, so forms and links added
//    after page load are included.
// 2. On-page warning (PRD P7): if the page has a password field, it asks the service
//    worker for the risk level once, at page load or the first time a password field
//    gets focus (before the user can type). If the level is Suspicious or High Risk it
//    shows a banner. Pages without a password field are not scored here.
// No network calls.

const BANNER_MAX_REASONS = 3;
const BANNER_NOTE =
  "This is an automatic estimate, not a guarantee. Check the address before entering any details.";

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || message.type !== "BS_GET_PAGE_RULES") return false;
  const result = runPageRules(document, window.location.href);
  console.log(`BrowseShield AI page rules took ${result.duration_ms.toFixed(2)} ms`);
  sendResponse(result);
  return false;
});

let pageScored = false;

function isPasswordInput(el) {
  return el instanceof HTMLInputElement && el.type.toLowerCase() === "password";
}

async function scorePage() {
  if (pageScored) return;
  pageScored = true;
  const { rules } = runPageRules(document, window.location.href);
  let result = null;
  try {
    result = await chrome.runtime.sendMessage({ type: "BS_SCORE_PAGE", rules });
  } catch (error) {
    console.error("BrowseShield AI could not score the page:", error);
  }
  if (result && (result.level === "suspicious" || result.level === "high")) showBanner(result);
}

function el(tag, className, text) {
  const node = Document.prototype.createElement.call(document, tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;   // plain text only
  return node;
}

// The banner lives in a closed shadow root, so the page's CSS and scripts cannot reach into it.
// The page's CSS can still style the outer element, unless our rules for it are !important.
// A script of the page can remove or cover the banner; that cannot be prevented here.
// It warns but does not block typing. scorePage() runs once, so there is only one banner.
function showBanner(result) {
  const host = el("div");
  const root = host.attachShadow({ mode: "closed" });
  const style = el("style");
  style.textContent = `
    :host { all: initial !important; display: block !important; }
    * { box-sizing: border-box; }
    .box { position: fixed; top: 0; left: 0; right: 0; z-index: 2147483647;
      max-height: 100vh; overflow-y: auto;
      display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 4px 24px; align-items: start;
      padding: 14px max(20px, calc(50vw - 520px)) 16px;
      font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; text-align: left; color: #16202c;
      background: #fdf1d6; box-shadow: 0 1px 0 rgb(22 32 44 / 25%), 0 6px 20px rgb(22 32 44 / 22%); }
    .box.high { background: #fde7e3; }
    /* The same level bar as in the popup: two or three filled parts. */
    .box::before { content: ""; position: absolute; top: 0; left: 0; right: 0; height: 6px;
      background: linear-gradient(90deg, #c98a00 0 66%, #cbd2da 66%); }
    .box.high::before { background: #c62817; }
    .title { grid-column: 1; margin: 4px 0 0; font-size: 18px; font-weight: 700; line-height: 1.3; color: #7a4d00; }
    .high .title { color: #9c1c12; }
    ul { grid-column: 1 / -1; margin: 4px 0 0; padding-left: 18px; max-width: 80ch; overflow-wrap: anywhere; }
    li { margin: 2px 0; }
    .note { grid-column: 1 / -1; margin: 4px 0 0; font-size: 13px; color: #4a5461; }
    button { grid-column: 2; grid-row: 1; margin: 4px 0 0; padding: 7px 14px; font: inherit; font-weight: 600;
      color: #16202c; background: #ffffff; border: 1px solid #6b7683; border-radius: 6px; cursor: pointer; }
    button:hover { background: #eef1f4; }
    button:focus-visible { outline: 2px solid #0f4c81; outline-offset: 2px; }`;
  const box = el("div", `box ${result.level}`);
  box.setAttribute("role", "alert");
  box.append(el("p", "title", `BrowseShield AI: ${result.text}. Think before entering a password here.`));
  const list = el("ul");
  for (const reason of result.reasons.slice(0, BANNER_MAX_REASONS)) list.append(el("li", "", reason));
  box.append(list, el("p", "note", BANNER_NOTE));
  const dismiss = el("button", "", "Dismiss");
  dismiss.addEventListener("click", () => host.remove());
  box.append(dismiss);
  root.append(style, box);
  dom.get(Document, document, "documentElement").append(host);
}

if (dom.all(document, 'input[type="password" i]').length > 0) scorePage();
EventTarget.prototype.addEventListener.call(document, "focusin", (event) => {
  if (isPasswordInput(event.target)) scorePage();
}, true);
