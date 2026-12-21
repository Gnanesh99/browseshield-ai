# BrowseShield AI: Product Requirements Document

Version 1.0 · December 10, 2026 · To be built with Claude Code

## 1. Overview

BrowseShield AI is a Chrome extension (Manifest V3) with two modules:

- **Protect:** checks each page the user visits and labels it Safe, Suspicious or High Risk, with plain-language reasons.
- **Audit:** scans a project ZIP that a website owner uploads and reports security issues, each with a suggested fix.

Processing happens on the user’s own machine by default. A “Safe” label only means no significant threat was detected. It never means the site is guaranteed secure.

## 2. Goals and Non-Goals

**Goals**

- Detect likely phishing pages in real time using URL features, page rules and a small ML model.
- Explain every warning with the specific indicators that triggered it.
- Let a website owner scan their own project and get an evidence-based report.
- Keep data local: no browsing data or source code is sent to any cloud service.

**Non-goals (not in this version)**

- MobileBERT, ensembles or any deep-learning model.
- Email scanning, other browsers, mobile.
- GitHub integration, continuous scanning, runtime testing.
- AI-generated findings or AI-written explanations. Findings come only from tool output and fixed rule text.

## 3. Users

- **Everyday browser user:** wants a warning before entering a password on a bad site.
- **Website owner or developer (including vibe coders):** wants to check their own project before deploying.

## 4. Requirements

### 4.1 Protect module

| ID | Requirement |
| --- | --- |
| P1 | On each page load, read the page URL and the page’s HTML (forms, links, hidden elements). |
| P2 | Extract about 15 to 20 URL features (for example: URL length, number of dots, IP address as host, ‘@’ symbol, number of subdomains, hyphens, digits). |
| P3 | Run a trained Random Forest model inside the extension. No server call. |
| P4 | Run page rules: password field present, form posting to a different domain, hidden iframe, IP address as host, brand look-alike domain (checked against about 30 well-known brands using edit distance). |
| P5 | Combine the model probability and the rule hits into one risk level: Safe, Suspicious or High Risk. |
| P6 | Show the risk level and one line per triggered indicator in the popup. |
| P7 | If the page is Suspicious or High Risk and has a password field, show a warning on the page before the user types. |
| P8 | Never use the words ‘safe’ or ‘secure’ as a guarantee. Use ‘No significant threat detected’. |

### 4.2 Audit module

| ID | Requirement |
| --- | --- |
| A1 | The owner uploads a project ZIP from an extension page and ticks an explicit consent box before the scan starts. |
| A2 | Validate the ZIP before extracting: allowed file types only, maximum ZIP size, maximum number of files, maximum total uncompressed size, maximum compression ratio, and rejection of path traversal (paths containing ‘../’, absolute paths, symbolic links). Initial limits can be tuned later. |
| A3 | Extract to a temporary folder and delete it after the scan. |
| A4 | Run Semgrep with our own rules for: hardcoded secrets and keys, XSS (for example innerHTML, document.write), SQL built by string concatenation, eval and dynamic execution, debug mode left on, wildcard CORS. |
| A5 | Check dependencies with npm audit (package.json) and pip-audit (requirements.txt). |
| A6 | Convert all tool output into one finding format: name, severity (Critical, High, Medium, Low), confidence, file, line, evidence, impact, suggested fix. |
| A7 | Show a report page sorted by severity. Suggested fixes come from fixed text written per rule. |
| A8 | State on the report that static analysis cannot find every vulnerability. |

**Constraints for Audit**

- Browsers cannot run Semgrep, so Audit needs a small local service (FastAPI) running on the user’s own machine.
- npm audit and pip-audit need internet access to fetch advisory data. The report must say so.
- Semgrep runs on Linux and macOS. On Windows, run it inside WSL.
- Supported languages: JavaScript/TypeScript and Python only.

## 5. Final Tech Stack

| Layer | Choice | Purpose |
| --- | --- | --- |
| Extension | JavaScript, HTML, CSS, Chrome Manifest V3 | Popup, content script, service worker. No framework. |
| ML training | Python, pandas, scikit-learn, Jupyter Notebook | Build and test the Random Forest. |
| Model in browser | Trees exported to JSON and read by a short JavaScript function | Prediction with no server and no extra library. |
| Data | PhishTank or OpenPhish (phishing), Tranco list (legitimate) | Labeled URLs. |
| Audit service | Python, FastAPI | Receives the ZIP and runs scanners locally. |
| Scanners | Semgrep, npm audit, pip-audit | Evidence-based findings. |
| Testing | pytest for Python, manual checks in Chrome | Verify each phase. |
| Tools | VS Code, Git and GitHub, Node.js, Python 3.11 or newer, Chrome | Development. |

## 6. Project Structure

```
browseshield/
  extension/    manifest.json, background.js, content.js, features.js,
                rules.js, model.js, scorer.js, popup/, report/
  ml/           notebooks/, data/, export_model.py
  audit_service/ main.py, zip_validator.py, scanners/, semgrep_rules/
  tests/
  docs/         PRD.md, results.md
  CLAUDE.md
```

## 7. Phases

Each phase must be finished and tested before the next one starts.

### Phase 1: Project setup and extension skeleton

- Create the folder structure, Git repository and CLAUDE.md (short summary of this PRD and the working rules in section 8).
- Build a Manifest V3 extension with a content script, a service worker and a popup.
- **Done when:** the extension loads in Chrome and the popup shows the URL of the current tab.

### Phase 2: Feature extraction in the extension

- Write features.js to compute the URL features (P2).
- Write rules.js to read the page and report which page rules fired (P4), except the brand check.
- **Done when:** on 10 sample pages the popup lists the computed features and fired rules, and page load is not noticeably slowed.

### Phase 3: Dataset and baseline model

- Download phishing URLs and legitimate URLs. Remove duplicates and dead entries.
- Include legitimate URLs that have paths, not only homepages, so the model cannot learn ‘long URL means phishing’.
- Compute the same features in Python, train a Random Forest with a train/test split, and record accuracy, precision, recall and false-positive rate in docs/results.md.
- **Done when:** the model is trained, the numbers are saved, and they are compared with a simple rule-only baseline.

### Phase 4: Run the model inside the extension

- Export the trained trees to a JSON file with export\_model.py.
- Write model.js to load the JSON and return a probability.
- Write a test that feeds the same 50 URLs to the Python model and to model.js.
- **Done when:** both give the same probability (within rounding) for all 50 URLs.

### Phase 5: Risk scoring, explanations and warning (MVP complete)

- Add the brand look-alike check (P4).
- Write scorer.js to combine the probability and rule hits into Safe, Suspicious or High Risk, and to produce one reason line per indicator (P5, P6).
- Add the on-page warning for password fields (P7) and the wording rule (P8).
- Set the thresholds using the baseline results.
- **Done when:** on 20 known phishing pages and 20 popular legitimate pages, the labels and reasons make sense, and results are recorded in docs/results.md.

### Phase 6: Audit service and safe ZIP upload

- Build the FastAPI service with an upload endpoint.
- Write zip\_validator.py for A2 and A3, with pytest tests for: path traversal, absolute paths, symbolic links, oversized archives, too many files, high compression ratio.
- Add an upload page in the extension with the consent checkbox (A1).
- **Done when:** a valid ZIP is accepted, every malicious test ZIP is rejected, and the temporary folder is deleted after each scan.

### Phase 7: Scanners and findings

- Write the Semgrep rules (A4) and connect them to the service.
- Run npm audit and pip-audit (A5).
- Convert all output into the common finding format with fixed fix text (A6).
- Build a small deliberately vulnerable sample app with known planted flaws.
- **Done when:** the scan of the sample app reports the planted flaws with correct file and line.

### Phase 8: Report page and integration

- Build the report page (A7, A8) and connect it to the service.
- Add a link between the Protect popup and the Audit page.
- **Done when:** the full flow works: upload ZIP, consent, scan, report with severity order.

### Phase 9: Testing and evaluation

- **Protect:** accuracy, precision, recall and false-positive rate on the held-out set; check about 50 real pages; measure time added per page.
- **Audit:** planted flaws found versus missed on the sample apps; scan time.
- Record every number in docs/results.md. Write down the limitations honestly.
- **Done when:** all results are recorded and the demo runs end to end.

## 8. Working Rules for Claude Code

- Work on one phase at a time and do not start the next until ‘Done when’ is met.
- Do not add features, libraries or files that are not in this PRD. Ask first.
- Write tests for the feature parity check (Phase 4) and the ZIP validator (Phase 6).
- No secrets in code. The Protect module makes no network calls.
- Never invent results. Only write numbers that were actually measured.
- Keep code in small modules that match the structure in section 6.

## 9. Risks

- **Dataset bias:** legitimate URLs from Tranco are mostly short homepages. Mitigation: sample URLs with paths (Phase 3).
- **Feature mismatch between Python and JavaScript:** mitigation is the parity test (Phase 4).
- **False positives on legitimate sites:** mitigation is tuning thresholds on popular sites (Phase 5).
- **Audit is not fully local-first:** it needs a local service and internet for dependency checks. This is stated in the UI and the report.

## 10. Open Decisions

- Final choice of phishing and legitimate datasets.
- Risk thresholds, set after the baseline results in Phase 3.
- Exact ZIP limits for A2.
