// Saves the report as one HTML file. It is built with the same code as the page
// (report_view.js), so the browser escapes every text. The file has no scripts, and its
// own policy blocks scripts and every network request.

const FILE_POLICY = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";

function reportFileName(date) {
  const two = (number) => String(number).padStart(2, "0");
  return `browseshield-report-${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())}.html`;
}

// Everything outside <main> is fixed text of ours. `css` is our own upload.css.
function reportHtml(report, css) {
  const main = element(document, "main", "", [
    element(document, "h1", "", "BrowseShield Audit report"),
    ...reportNodes(document, report, { interactive: false }),
  ]);
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="${FILE_POLICY}">
<meta name="viewport" content="width=device-width">
<title>BrowseShield Audit report</title>
<style>
${css}</style>
</head>
<body>
${main.outerHTML}
</body>
</html>
`;
}

async function downloadReport(report) {
  const css = await (await fetch("upload.css")).text();   // a file of this extension
  const address = URL.createObjectURL(new Blob([reportHtml(report, css)], { type: "text/html;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = address;
  link.download = reportFileName(report.scannedAt);
  link.click();
  setTimeout(() => URL.revokeObjectURL(address), 60_000);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { FILE_POLICY, reportFileName };
}
