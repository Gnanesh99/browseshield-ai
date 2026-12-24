# BrowseShield AI: what is built, and a demo

## What is built

| PRD phase | Implemented | Not implemented or only partly |
|---|---|---|
| 1 Skeleton | Extension with popup, content script and service worker | |
| 2 Features | 18 address features, 5 page rules | |
| 3 Dataset and model | 12,000 addresses, Random Forest, comparison with a rule-only baseline | Dead phishing addresses were not removed: that would mean visiting them |
| 4 Model in the extension | Trees as JSON, same results as Python | |
| 5 Risk level and warning | Three levels, reasons, brand check, banner | The label is "No significant threat detected" instead of "Safe" (P8) |
| 6 ZIP upload | Local service, ZIP checks, consent, deletion | |
| 7 Scanners | Semgrep rules, npm audit, pip-audit, masked secrets | 8 of 45 planted problems are not found |
| 8 Report | Sorted report, filters, download as HTML, link in the popup | |
| 9 Evaluation | Final score on the test set, security review, speed and memory, limitations | See "Not tested" in `docs/limitations.md` |

**Future ideas, not in this version:** newer training data, more brands, checking frames, more languages in
Audit, support for `yarn.lock` and `poetry.lock`, a progress display for long scans, making Audit on native Windows as fast
as on Linux or making the WSL way easier, scanning big projects in parts. The PRD also leaves out deep
learning, email, other browsers and GitHub integration.

## Demo (about 5 minutes)

Before you start: install everything as the README says, start the Audit service, and open the
Audit page once to save the token. Go to the project folder in a second PowerShell window.

**Prepare the sample projects.** This writes three ZIP files with made-up secrets:

```powershell
.\.venv\Scripts\python.exe tests\sample_apps.py --zip demo_zips
```

**Prepare the fake login page.** Keep this window open; Ctrl+C stops it:

```powershell
.\.venv\Scripts\python.exe -m http.server 8000 --bind 127.0.0.1 --directory tests
```

**Part 1: Protect**

1. Open a well-known site, for example `https://www.wikipedia.org/`, and click the BrowseShield AI icon. Show the
   level and the note that this is an estimate. Say the level you really see: it can be a false alarm.
2. Open `http://127.0.0.1:8000/warning_demo.html`. The banner says "High Risk" before anything is typed. The page
   names PayPal, is not on a PayPal address, and its form goes to another site.
3. Click the icon and open "Details" to show the reasons, the model score and the rules.

**Part 2: Audit**

4. In the popup, click "Check your own project (Audit)".
5. Choose `demo_zips\express_react.zip`, tick the consent box and start the scan. Leave the online box empty: this part
   works without internet.
6. Show the order by severity, one finding with its file, line and suggested fix, and that secrets are masked.
7. Scan `demo_zips\clean.zip`. It has one false alarm, a label text that looks like a password. We left it in: tools like this are not perfect.
8. Tick the online box and scan `express_react.zip` again. Known problems of old packages are added.
9. Click "Download report (HTML)" and open the file.

**Finish with the limits:** open `docs/limitations.md`.

Delete the folder `demo_zips` afterwards.
