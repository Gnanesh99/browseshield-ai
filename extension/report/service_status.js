// Is the Audit service running on this computer? For the line at the top of the Audit page.
// It asks without the token, so the service refuses, and its refusal shows that it runs.
// The page only ever shows the fixed texts below, never a text from the answer.

const STATUS_URL = "http://127.0.0.1:8765/";
const SERVICE_STATUS = {
  running: "Service running",
  stopped: "Service not running",
  other: "Service not running. Another program may be using port 8765.",
};

// Returns a key of SERVICE_STATUS.
async function serviceStatus(ask = fetch) {
  let response;
  try {
    response = await ask(STATUS_URL, { cache: "no-store", signal: AbortSignal.timeout(3000) });
  } catch {
    return "stopped";
  }
  try {
    const { status, code } = await response.json();
    if (status === "error" && ["forbidden", "bad_token"].includes(code)) return "running";
  } catch {
    // Not an answer of our service.
  }
  return "other";
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { SERVICE_STATUS, STATUS_URL, serviceStatus };
}
