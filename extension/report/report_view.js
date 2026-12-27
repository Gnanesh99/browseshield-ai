// Turns a report (report.js) into page elements. Used for the page and for the download.
// File names, code lines and messages come from the uploaded ZIP and are not trusted:
// every text goes through element(), which only uses textContent. Attributes never hold
// text from the ZIP.

if (typeof require !== "undefined") {   // only in Node's test runner
  Object.assign(globalThis, require("./report.js"));
}

function element(doc, tag, className, content = []) {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (Array.isArray(content)) node.append(...content);
  else node.textContent = visibleText(content);
  return node;
}

function textList(doc, texts) {
  // <bdi> keeps right-to-left text from moving the text around it.
  return element(doc, "ul", "", texts.map((text) =>
    element(doc, "li", "", [element(doc, "bdi", "", text)])));
}

// Each row: label, value, tag of the value, and a fixed class name for the layout.
function fieldList(doc, rows) {
  return element(doc, "dl", "", rows.map(([label, value, tag = "bdi", className = ""]) =>
    element(doc, "div", className, [
      element(doc, "dt", "", label),
      element(doc, "dd", "", [element(doc, tag, "", value)]),
    ])));
}

function headerPart(doc, report) {
  return [
    element(doc, "h2", "headline", report.headline),
    element(doc, "div", "overview", [
      fieldList(doc, [
        ["Project (ZIP file)", report.projectName],
        ["Scan date", report.scannedAt.toLocaleString("en-GB", { dateStyle: "long", timeStyle: "long" })],
        ...report.tools,
        ["Rule set", report.ruleSet],
      ]),
      element(doc, "div", "limitations", [
        element(doc, "h3", "", "Limitations"),
        textList(doc, LIMITATIONS),
      ]),
    ]),
  ];
}

function howToFixPart(doc, { text, command }) {
  return element(doc, "div", "how-to-fix", [
    element(doc, "strong", "", "How to fix"),
    element(doc, "p", "", text),
    element(doc, "code", "command", command),
  ]);
}

function checksPart(doc, report) {
  const calm = ["completed", "not_requested", "nothing_to_check"];   // anything else needs a look
  return [element(doc, "h3", "", "Checks"), element(doc, "div", "checks", report.checks.map((check) =>
    element(doc, "div", `check ${check.status === "completed" ? "done" : "attention"}`, [
      element(doc, "strong", calm.includes(check.status) ? "" : "problem", `${check.name}: ${check.statusText}`),
      element(doc, "p", "", check.message),
      ...(check.details.length ? [textList(doc, check.details)] : []),
      ...(check.howToFix ? [howToFixPart(doc, check.howToFix)] : []),
    ])))];
}

function findingPart(doc, finding) {
  const known = SEVERITIES.includes(finding.severity) ? finding.severity.toLowerCase() : "low";
  return element(doc, "article", `finding ${known}`, [
    element(doc, "h4", "", finding.name),
    fieldList(doc, [
      ["Severity", finding.severity, "bdi", "severity"],
      ["Confidence", finding.confidence],
      ["File", finding.file, "code", "file"],
      ["Line", finding.line],
      ["Evidence (masked)", finding.evidence, "code", "evidence"],
      ["Impact", finding.impact, "bdi", "half"],
      ["Suggested fix", finding.fix, "bdi", "half"],
      ["Rule ID", finding.rule_id, "code", "wide"],
      ...finding.notes.map((note) => ["Note", note, "bdi", "wide"]),
    ]),
  ]);
}

function notShownPart(doc, report) {
  if (!report.notShown.total) return [];
  return [element(doc, "div", "limitations", [
    element(doc, "p", "", `${report.notShown.total} more not shown, because the list is limited. ` +
      "They are included in the counts. By rule:"),
    textList(doc, report.notShown.byRule.map(([rule, count]) => `${rule}: ${count}`)),
  ])];
}

function skippedPart(doc, report) {
  const more = report.skippedFilesTotal - report.skippedFiles.length;
  const nodes = [
    element(doc, "h3", "", "Not checked"),
    element(doc, "p", "", `${plural(report.filesExtracted, "file")} unpacked. ` +
      `${plural(report.skippedFilesTotal, "file")} of other types and ` +
      `${plural(report.skippedFolders.length, "folder name")} skipped.`),
  ];
  if (report.skippedFolders.length) {
    nodes.push(textList(doc, report.skippedFolders.map(([name, count]) => `${name} (entries: ${count})`)));
  }
  if (report.skippedFilesTotal) {
    nodes.push(element(doc, "details", "", [
      element(doc, "summary", "", "Skipped files"),
      textList(doc, [...report.skippedFiles, ...(more > 0 ? [`${more} more not shown`] : [])]),
    ]));
  }
  return nodes;
}

// The counts are buttons on the page (they filter the list) and plain text in the download.
function findingsPart(doc, report, interactive) {
  const articles = report.findings.map((finding) => [finding, findingPart(doc, finding)]);
  const choices = [["All", report.total, null], ...report.counts.map(([name, count]) => [name, count, name])];
  const shown = element(doc, "p", "note", "");
  const items = choices.map(([label, count]) =>
    element(doc, interactive ? "button" : "span", "count", `${label}: ${count}`));

  function choose(index) {
    const [label, count, severity] = choices[index];
    const visible = new Set(filterFindings(report.findings, severity));
    for (const [finding, article] of articles) article.hidden = !visible.has(finding);
    items.forEach((item, i) => item.setAttribute("aria-pressed", String(i === index)));
    shown.textContent = `Showing ${visible.size} of ${count} (${label}).`;
  }
  if (interactive) {
    items.forEach((item, index) => {
      item.setAttribute("type", "button");
      item.addEventListener("click", () => choose(index));
    });
    choose(0);
  }
  return [
    element(doc, "h3", "", "Findings by severity"),
    element(doc, "div", "counts", items),
    ...(interactive ? [shown] : []),
    ...notShownPart(doc, report),
    ...articles.map(([, article]) => article),
  ];
}

function reportNodes(doc, report, { interactive }) {
  return [
    ...headerPart(doc, report),
    ...checksPart(doc, report),
    ...findingsPart(doc, report, interactive),
    ...skippedPart(doc, report),
  ];
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { element, reportNodes };
}
