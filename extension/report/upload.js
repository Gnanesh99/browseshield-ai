// Upload page for BrowseShield Audit (PRD A1). Sends the chosen ZIP to the service on
// this computer, only after the consent box is ticked, and shows the report.
// The report stays in this variable only: it is not saved, and is gone when the tab closes.

const SERVICE_URL = "http://127.0.0.1:8765/audit/upload";
const MAX_ZIP_BYTES = 50 * 1024 * 1024;
const TOKEN_KEY = "auditToken";   // localStorage of the extension: websites cannot read it

const byId = (id) => document.getElementById(id);
const tokenInput = byId("token");
const zipInput = byId("zip");
const consentBox = byId("consent");
const onlineBox = byId("online");
const sendButton = byId("send");
let sending = false;
let report = null;

function ready() {
  return !sending && consentBox.checked && zipInput.files.length === 1 && tokenInput.value.trim() !== "";
}

function clearConsent() {
  consentBox.checked = false;
  onlineBox.checked = false;
}

function updateButton() {
  sendButton.disabled = !ready();
}

function addItems(list, texts) {
  list.replaceChildren(...texts.map((text) => {
    const item = document.createElement("li");
    item.textContent = visibleText(text);
    return item;
  }));
}

function show(title, message, { details = [], rejected = false } = {}) {
  byId("result").className = rejected ? "result rejected" : "result";
  byId("result-title").textContent = title;
  byId("result-message").textContent = visibleText(message);
  addItems(byId("result-details"), details);
}

function clearReport() {
  report = null;
  byId("report").classList.add("hidden");
  byId("report-body").replaceChildren();
}

function showAccepted(result, projectName) {
  const built = buildReport(result, projectName);
  byId("report-body").replaceChildren(...reportNodes(document, built, { interactive: true }));
  report = built;
  byId("report").classList.remove("hidden");
  show("Check finished", "The report is below. The temporary copy of your project has been deleted.");
}

function showProblem(result) {
  if (result.code === "bad_token") {
    show("Wrong token", "Copy the token from the service window and paste it again.", { rejected: true });
  } else if (result.status === "rejected") {
    show("ZIP rejected", result.message, {
      rejected: true,
      details: result.entry ? [`Entry: ${result.entry}`] : [],
    });
  } else {
    show("Check failed", result.message, { rejected: true });
  }
}

// Not during an upload: the service is busy then and could answer late.
async function checkService() {
  if (sending) return;
  const state = await serviceStatus();
  if (sending) return;
  byId("service-status").textContent = SERVICE_STATUS[state];
  byId("service-help").classList.toggle("hidden", state === "running");
}

async function send() {
  const file = zipInput.files[0];
  clearReport();
  if (file.size > MAX_ZIP_BYTES) {
    show("ZIP too large", `This ZIP is larger than the 50 MB limit. It was not uploaded.`,
      { rejected: true });
    return;
  }
  const token = tokenInput.value.trim();
  if (!/^[\w-]+$/.test(token)) {
    show("Wrong token", "The token has only letters, digits, - and _. Copy it again from the service window.",
      { rejected: true });
    return;
  }
  show("Checking…", "The service on this computer is checking the project. This can take a few minutes.");

  const headers = { "Content-Type": "application/zip", "X-BrowseShield-Token": token };
  if (onlineBox.checked) headers["X-BrowseShield-Online"] = "yes";
  let response;
  try {
    response = await fetch(SERVICE_URL, {
      method: "POST",
      headers,
      body: file,
    });
  } catch {
    show("No answer from the service", "Check that the BrowseShield Audit service is running on this " +
      "computer and that the ZIP file has not been moved or changed, then try again.", { rejected: true });
    return;
  }
  let result;
  try {
    result = await response.json();
    if (response.ok) showAccepted(result, file.name);
  } catch {
    clearReport();
    show("Check failed", "The service sent an answer this page cannot read.", { rejected: true });
    return;
  }
  if (response.status !== 401) localStorage.setItem(TOKEN_KEY, token);
  if (!response.ok) showProblem(result);
}

byId("upload-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!ready()) return;
  sending = true;
  updateButton();
  try {
    await send();
  } finally {
    sending = false;
    clearConsent();   // consent is given for one upload at a time
    updateButton();
    checkService();
  }
});

zipInput.addEventListener("change", () => {
  clearConsent();
  updateButton();
});
byId("download").addEventListener("click", async () => {
  byId("download-problem").textContent = "";
  try {
    await downloadReport(report);
  } catch {
    byId("download-problem").textContent = "The report could not be saved. Try again.";
  }
});
consentBox.addEventListener("change", updateButton);
tokenInput.addEventListener("input", updateButton);

window.addEventListener("focus", checkService);
checkService();
tokenInput.value = localStorage.getItem(TOKEN_KEY) || "";
updateButton();
