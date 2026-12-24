// Upload page for BrowseShield Audit (PRD A1). Sends the chosen ZIP to the service on
// this computer, only after the consent box is ticked, and shows the result.
// File names in the result come from the ZIP, so everything is written with textContent.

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
    item.textContent = text;
    return item;
  }));
}

function show(title, message, { details = [], rejected = false, skipped = [], skippedTotal = 0, raw = null } = {}) {
  byId("result").className = rejected ? "result rejected" : "result";
  byId("result-title").textContent = title;
  byId("result-message").textContent = message;
  addItems(byId("result-details"), details);
  byId("skipped").classList.toggle("hidden", skippedTotal === 0);
  byId("skipped-title").textContent = skippedTotal > skipped.length
    ? `Skipped files (first ${skipped.length} of ${skippedTotal})`
    : `Skipped files (${skippedTotal})`;
  addItems(byId("skipped-files"), skipped);
  byId("raw").classList.toggle("hidden", raw === null);
  byId("raw-json").textContent = raw === null ? "" : JSON.stringify(raw, null, 2);
}

function readableSize(bytes) {
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

const STATUS_TEXT = {
  completed: "done",
  incomplete: "not complete",
  could_not_run: "could not run",
  not_requested: "not selected",
  nothing_to_check: "nothing to check",
};

function checkLines(checks) {
  return checks.flatMap((check) => [
    `${check.name}: ${STATUS_TEXT[check.status] || check.status}. ${check.message}`,
    ...check.details.map((detail) => `– ${detail}`),
  ]);
}

function showAccepted(result) {
  const folders = Object.entries(result.skipped_folders).map(([name, count]) => `${name} (entries: ${count})`);
  const counts = Object.entries(result.severity_counts).map(([severity, count]) => `${severity} ${count}`);
  show(`Findings: ${result.findings_total}`, result.message, {
    details: [
      `By severity: ${counts.join(", ")}`,
      ...(result.not_shown.total ? [`Findings list: ${result.not_shown.message}`] : []),
      ...checkLines(result.checks),
      `ZIP size: ${readableSize(result.zip_bytes)}, ${result.entries_total} entries`,
      `Unpacked for checking: ${result.files_extracted} files, ${readableSize(result.bytes_extracted)}`,
      `Skipped folders, not checked: ${folders.length ? folders.join(", ") : "none"}`,
      `Skipped files of other types, not checked: ${result.skipped_files_total}`,
      "The temporary copy has been deleted.",
    ],
    skipped: result.skipped_files,
    skippedTotal: result.skipped_files_total,
    raw: { findings: result.findings, not_shown: result.not_shown },
  });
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

async function send() {
  const file = zipInput.files[0];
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
  } catch {
    show("Check failed", "The service sent an answer this page cannot read.", { rejected: true });
    return;
  }
  if (response.status !== 401) localStorage.setItem(TOKEN_KEY, token);
  if (response.ok) showAccepted(result);
  else showProblem(result);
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
  }
});

zipInput.addEventListener("change", () => {
  clearConsent();
  updateButton();
});
consentBox.addEventListener("change", updateButton);
tokenInput.addEventListener("input", updateButton);

tokenInput.value = localStorage.getItem(TOKEN_KEY) || "";
updateButton();
