// The data of the BrowseShield Audit report (PRD A7, A8): order, headline, status texts.
// No page access and no network calls. The report is only kept in the memory of the tab.
// Shown on the page by report_view.js and saved as a file by report_file.js.

const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const CONFIDENCES = ["High", "Medium", "Low"];

const LIMITATIONS = [
  "Static analysis cannot find every vulnerability. No findings does not mean that the project is secure.",
  "The code scan reads the code and never runs it. It cannot judge business logic, whether one user can " +
    "read another user's data, or settings outside the ZIP.",
  "The npm and Python checks need the internet. They only run if you select them, and only cover " +
    "exact versions with a published advisory.",
];

const STATUS_TEXT = {
  completed: "Done",
  incomplete: "Partly done",
  could_not_run: "Could not run",
  not_requested: "Not selected",
  nothing_to_check: "Nothing to check",
};

// Characters that are invisible or change the direction of text, so a name can look like
// another name. They are shown as [U+202E]. A normal space and a tab stay.
const HIDDEN_CHARACTERS =
  /(?![ \t])[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Z}\p{Default_Ignorable_Code_Point}]/gu;

function visibleText(value) {
  return String(value ?? "").replace(HIDDEN_CHARACTERS, (character) =>
    `[U+${character.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}]`);
}

function plural(count, word) {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

// A check that failed must never look like a check that found nothing. An unknown status
// counts as not complete.
function headline(total, checks) {
  const selected = checks.filter((check) => check.status !== "not_requested");
  const complete = selected.every((check) => ["completed", "nothing_to_check"].includes(check.status));
  const gaveResult = selected.some((check) => ["completed", "incomplete"].includes(check.status));
  if (total > 0) return plural(total, "finding") + (complete ? "" : ", but the check is not complete");
  if (!gaveResult) return "No result: nothing could be checked";
  if (!complete) return "Not complete: no full result for some checks";
  return "No findings in the checks that ran";
}

function toolText(check) {
  if (check.tool_version) return check.tool_version;
  if (check.status === "not_requested") return "not used (check not selected)";
  if (check.status === "nothing_to_check") return "not used (nothing to check)";
  return "version not known (the check did not finish)";
}

function rank(list, value) {
  const index = list.indexOf(value);
  return index === -1 ? list.length : index;
}

function sortFindings(findings) {
  return [...findings].sort((a, b) => rank(SEVERITIES, a.severity) - rank(SEVERITIES, b.severity)
    || rank(CONFIDENCES, a.confidence) - rank(CONFIDENCES, b.confidence));   // else: keep the order
}

// `result` is the answer of the service, `projectName` the file name of the ZIP.
function buildReport(result, projectName) {
  const checks = result.checks.map((check) => ({
    name: check.name,
    status: check.status,
    statusText: STATUS_TEXT[check.status] || `Not complete (unknown status: ${check.status})`,
    message: check.message,
    details: check.details,
    howToFix: check.how_to_fix || null,   // { text, command }, only for some checks
  }));
  const scannedAt = new Date(result.scanned_at);
  if (Number.isNaN(scannedAt.getTime())) throw new Error("The answer has no scan date");
  return {
    projectName,
    scannedAt,
    tools: result.checks.filter((check) => check.tool).map((check) => [check.tool, toolText(check)]),
    ruleSet: `${result.rule_set.name}, ${plural(result.rule_set.rules, "rule")}, ` +
      `fingerprint ${result.rule_set.fingerprint}`,
    headline: headline(result.findings_total, checks),
    checks,
    total: result.findings_total,
    counts: SEVERITIES.map((severity) => [severity, result.severity_counts[severity] || 0]),
    findings: sortFindings(result.findings),
    notShown: { total: result.not_shown.total, byRule: Object.entries(result.not_shown.by_rule) },
    skippedFolders: Object.entries(result.skipped_folders),
    skippedFiles: result.skipped_files,
    skippedFilesTotal: result.skipped_files_total,
    filesExtracted: result.files_extracted,
  };
}

// Findings in the list for one severity, or all of them for null.
function filterFindings(findings, severity) {
  return severity === null ? findings : findings.filter((finding) => finding.severity === severity);
}

// Lets Node's test runner load this file. Ignored in the browser.
if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    LIMITATIONS, SEVERITIES, STATUS_TEXT, buildReport, filterFindings, headline, plural, sortFindings, visibleText,
  };
}
