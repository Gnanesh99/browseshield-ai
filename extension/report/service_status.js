// The status line in "How to use Audit": is the Audit service running on this computer?
// It asks without the token, so the service refuses, and its refusal shows that it runs.
// The line only ever shows the fixed texts below, never a text from the answer.

const STATUS_URL = "http://127.0.0.1:8765/";
const SERVICE_STATUS = {
  checking: "Service: checking…",
  running: "Service: running",
  stopped: "Service: not running. Start it with step 1.",
  other: "Service: unclear. Another program may be using port 8765.",
};

async function serviceStatus(ask = fetch) {
  let response;
  try {
    response = await ask(STATUS_URL, { cache: "no-store", signal: AbortSignal.timeout(3000) });
  } catch {
    return SERVICE_STATUS.stopped;
  }
  try {
    const { status, code } = await response.json();
    if (status === "error" && ["forbidden", "bad_token"].includes(code)) return SERVICE_STATUS.running;
  } catch {
    // Not an answer of our service.
  }
  return SERVICE_STATUS.other;
}

// Asks only while the box is open: when it opens, and when the user comes back to the tab.
function watchServiceStatus(box, line) {
  async function update() {
    if (box.open) line.textContent = await serviceStatus();
  }
  box.addEventListener("toggle", () => {
    line.textContent = SERVICE_STATUS.checking;
    update();
  });
  window.addEventListener("focus", update);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { SERVICE_STATUS, STATUS_URL, serviceStatus };
}
