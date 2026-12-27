# BrowseShield AI: measured results

Only measured numbers are written here. Each section says when and how they were measured.

## Audit page: shorter version message and service status (2026-12-27)

Presentation only: no rule, limit or access check of the service changed. Checked on the Linux VM in Chromium with the
real extension, service and pip-audit (online):

| Situation | Shown |
|---|---|
| `requirements.txt` with `flask`, `requests`, `numpy` | "Could not run", one line with the count and the three names, "How to fix" |
| `flask==2.3.3`, `requests`, `numpy` | "Partly done", one line with the two names, "How to fix", 1 finding |
| Service stopped, then started, then back to the tab | "Service not running" with the commands, then "Service running" without a reload |
| Another program on port 8765 | "Service not running. Another program may be using port 8765." |
| Token header in the 5 status requests | never sent |

Tests: Python 396 passed, 3 skipped; extension 155 passed. One line of `test_pip_audit_gets_only_clean_pins` was changed for
the new wording, with the user's approval; its checks of secrets and commands are the same. **Not measured yet:** Chrome on Windows.

## Phase 9: final score on the held-out test set (measured once, 2026-12-24)

`ml/notebooks/final_test_evaluation.ipynb` scored the test set **one time** with the finished extension code (the
committed `model.json`, `features.js`, `model.js`, `brand.js` and `scorer.js`). The notebook was committed before the run. The
numbers are written down as they came out, and nothing in the model, cut-offs or rules was changed afterwards.

**What it measures:** 2,210 addresses (1,256 legitimate, 954 phishing) from sites that were not used for training.
Only signals from the address count: the model, the brand look-alike check and the IP address rule. The data has
no pages, so password fields, forms and page text could not count. No address in it has an IP number as host.

| | False-positive rate | Recall | Precision | Accuracy |
|---|---|---|---|---|
| **Flagged: Suspicious or High Risk** | **2.15%** (27 of 1,256) | **43.29%** (413 of 954) | 93.86% | 74.30% |
| High Risk only | 0% (0 of 1,256) | 5.14% (49 of 954) | 100% | 59.05% |
| Model alone, cut-off 0.908 | 1.11% (14) | 38.26% (365) | 96.31% | 72.71% |
| Model alone, cut-off 0.5 (Phase 3) | 12.34% (155) | 82.91% (791) | 83.62% | 85.61% |

| Group | Addresses | No significant threat detected | Suspicious | High Risk | Flagged |
|---|---|---|---|---|---|
| Legitimate homepages | 245 | 240 | 5 | 0 | 2.04% |
| Legitimate inner pages | 1,011 | 989 | 22 | 0 | 2.18% |
| Phishing, bare domain | 303 | 134 | 150 | 19 | 55.78% |
| Phishing, with path | 651 | 407 | 214 | 30 | 37.48% |

**What the numbers say:**
- **More than half of the phishing addresses (56.71%) are not flagged from the address alone.** "No significant threat detected"
  really is not a guarantee.
- **False alarms are about twice as common as on the earlier data** (0.41% on validation, 0.99% out-of-fold). The model alone
  gives 1.11%, close to the 1% it was tuned for. The other 13 false alarms come from the brand look-alike check,
  whose list of official sites was tuned on the training data. On new sites it is wrong more often than we measured before.
- No legitimate address got High Risk.
- The cut-offs trade recall for few false alarms: at 0.5 the model finds 83% but flags 12% of legitimate addresses.

**Not a completely new test set:** the model alone was already scored on it in Phase 3 (the last row, the same numbers
again). The levels, cut-offs and brand check had not been scored on it before.

**The data was rebuilt for this run,** because it is not stored in the project. Before scoring, four checks had to pass:

| Check | Result |
|---|---|
| All counts of `docs/dataset.md` | same |
| Model trained again and exported | `model.json` identical, byte for byte |
| Size of the four test groups | same: 245, 1,011, 303, 651 |
| The 50 test addresses stored in `tests/fixtures` | all in the test set |

The probabilities of 17 of those 50 addresses differed in the 16th decimal place (rounding). The stored file was kept.

## Phase 9: security review (2026-12-24)

The whole project was reviewed, not only the last change: once by hand and once by a separate
Claude agent that could only read the code (started with Claude Code's `/security-review`).
Each finding was reproduced before it was fixed, except where the table says otherwise. All
of them were in the code that was already on `main`.

| # | Severity | Finding | Reproduced | Status |
|---|---|---|---|---|
| 1 | Medium | Protect: a page with an element that has the banner's id got **no banner** | yes, in Chromium | fixed: the id is gone |
| 2 | Medium | Protect: the page's CSS could hide the banner | yes, in Chromium | fixed |
| 3 | Medium | Protect: a form field named like a DOM method (`getAttribute`) stopped the page rules, so there was **no banner** and no risk level | yes, in Chromium | fixed; one failing rule also no longer stops the others |
| 4 | Medium | Audit: secrets in the code line of **other** findings were shown in 23 of 33 tried forms, such as `login("admin", "...")`, `Authorization: "Basic ..."`, `getenv("API_KEY", "...")` | yes, with made-up secrets | fixed for all 33 and for 9 more forms; see the limit below |
| 5 | Low | Audit: a secret that was found was not hidden in other findings for `password: str = "..."` and for the password in `mysql://user:...@host` | in the code, then by a test | fixed |
| 6 | Low | Audit: a token pasted alone on a line of `requirements.txt` was quoted in the report | in the code, then by a test | fixed |
| 7 | Low | Audit: a comment ending in `\` hid the next package from the check, without a message | in the code, then by a test | fixed: same rule as pip |
| 8 | Low | Audit: an entry in one lockfile could hide the lockfile of another folder | in the code, then by a test | fixed |
| 9 | Low | Audit: 5,000 findings on one line took 28.7 s after the scan's own time limit | yes | fixed: 0.04 s |
| 10 | Info | A program of the same user, or one that takes port 8765 first, can receive the ZIP and the token | in the code | not fixed: a limitation |
| 11 | Info | A script of the page can remove or cover the banner | in the code | not fixed: cannot be prevented by an extension |

**Limit of number 4:** masking works with patterns. A secret made only of ordinary letters, in a place
where no word like "password" or "token" comes before it in quotes, can still be shown.
Because more is hidden now, some harmless text in the code lines is hidden too.

**Checked without a finding:** 19 requests to the running service (wrong, missing and double Host,
Origin and token, a website's preflight, WebSocket): all wrong ones were refused and none got a CORS header.
Also read: ZIP extraction, the commands and environment of the tools, temporary folders, logs,
manifest permissions, content security policy, messages between the parts, the HTML report and `ml/`.
A review can miss problems. This is not a guarantee.

| Check after the fixes (Linux) | Result |
|---|---|
| Python tests | 390 passed, 3 skipped (1 needs internet, 2 are for Windows only) |
| Extension tests | 148 passed, 1 skipped |
| The 4 new hostile-page tests on the old extension | 3 fail |
| `tests/rules_test.html` in Chromium | all rows PASS |
| Sample apps | same as before: 45 planted, 37 found, 1 false flag |

## Phase 9: speed, memory and cleanup (measured 2026-12-24)

The first tables are from the Linux VM (4 processors, 16 GB). Windows follows below. The scripts
are in `tests/`.

### What Protect adds to a page

`node tests/measure_protect.js`: Chromium 159.0.8154.112, 30 visits per page and browser, one browser with
and one without the extension, in turns. All pages are made up and local, so there is no internet delay.
Middle value; in brackets the value that 95% of the visits stay below.

| Page | Page load without | with | Main thread work without | with | JavaScript added | Memory added |
|---|---|---|---|---|---|---|
| Small, no password field | 16.1 ms (21.3) | 21.0 ms (26.4) | 16.4 ms (20.5) | 19.5 ms (24.6) | 1.0 ms | 0.3 MB |
| 5,000 links, no password field | 57.9 ms (95.1) | 173.8 ms (201.3) | 159.6 ms (212.7) | 169.0 ms (200.0) | 1.4 ms | 0.3 MB |
| Small login page | 19.3 ms (27.4) | 32.8 ms (40.2) | 18.3 ms (26.5) | 37.2 ms (44.2) | 6.0 ms | 0.6 MB |
| Login page with 5,000 links | 120.3 ms (136.3) | 217.0 ms (242.5) | 166.2 ms (184.4) | 225.8 ms (249.0) | 40.1 ms | 0.9 MB |

- Loading the model takes 32.7 ms, once each time the service worker wakes up. Scoring one address takes
  0.023 ms (average of 1,000). The worker uses 4.6 MB of JavaScript memory with the model loaded.
- **On the large pages the load event comes about 100 ms later**, but the browser does not do that much
  more work: on the page without a password field it is 9.5 ms. We did not look into why the event moves.
- "Memory" is JavaScript memory only. What Chrome needs for the extension's own process is not included.

### Scan time and memory of the Audit service

`python tests/measure_audit.py`: the real service, one upload each, no online checks. Memory is the highest
value of the service and all programs it starts. The made-up projects have ordinary JavaScript
without findings.

| Project | ZIP | Unpacked | Files | Time | Memory | Code scan |
|---|---|---|---|---|---|---|
| Sample app `express_react` | under 0.01 MB | under 0.01 MB | 8 | 2.4 s | 421 MB | done |
| Sample app `flask_django` | under 0.01 MB | under 0.01 MB | 7 | 2.4 s | 406 MB | done |
| Sample app `clean` | under 0.01 MB | under 0.01 MB | 7 | 2.3 s | 384 MB | done |
| 100 files of 5 KB | 0.06 MB | 0.47 MB | 100 | 4.8 s | 403 MB | done |
| 1,000 files of 5 KB | 0.63 MB | 4.75 MB | 1,000 | 27.4 s | 372 MB | done |
| 2,000 files of 5 KB | 1.26 MB | 9.49 MB | 2,000 | 53.1 s | 427 MB | done |
| At the file limit | 1.03 MB | 2.35 MB | 5,000 | 15.4 s | 364 MB | done |
| At the size limit | 19.60 MB | 199.31 MB | 220 | 120.7 s | 1,819 MB | **could not run: stopped after 120 s** |

- Without work the service uses about 35 MB.
- **A project can be within the size limit and still be too big for the code scan.** Then the report says that
  the scan was stopped, with no findings. In this test about 9.5 MB of code took 53 seconds.
- The online checks were not timed here: they depend on the connection.

| One step over a limit | Answer | Time |
|---|---|---|
| ZIP over 50 MB | refused: `zip_too_large` | 0.1 s |
| 50,001 entries | refused: `too_many_entries` | under 0.05 s |
| 5,001 files | refused: `too_many_files` | under 0.05 s |
| Over 200 MB unpacked | refused: `too_much_data` | under 0.05 s |
| Zip bomb (20 MB in 0.02 MB) | refused: `ratio_too_high` | under 0.05 s |

**Cleanup:** after every upload in both tables, 0 files or folders were left in the temporary folder.

### On the user's Windows PC (native Windows, measured by the user 2026-12-24)

Python 3.13.1, Chrome 159.0.8154.113, 12 processors, Semgrep for Windows (not WSL).

| Check | Result |
|---|---|
| Python tests | 391 passed, 2 skipped, 90.43 s |
| Extension tests | 148 passed, 0 failed, 1 skipped. The four hostile-page banner tests pass in Chrome on Windows |
| "Download report (HTML)" in Chrome | works |
| `tests/measure_protect.js` | first try: no output after its first line, see below. After the fix: 89 s, see the next table |

What Protect adds to a page there (30 rounds; middle value, in brackets the value that 95% stay below):

| Page | Page load without | with | Main thread work without | with | JavaScript added | Memory added |
|---|---|---|---|---|---|---|
| Small, no password field | 14.2 ms (25.0) | 28.1 ms (39.0) | 27.4 ms (38.1) | 32.4 ms (44.5) | 1.3 ms | 0.3 MB |
| 5,000 links, no password field | 48.9 ms (150.5) | 131.7 ms (171.5) | 125.0 ms (181.2) | 125.7 ms (174.1) | 1.3 ms | 0.3 MB |
| Small login page | 33.6 ms (55.2) | 39.7 ms (73.3) | 31.4 ms (62.2) | 54.5 ms (122.4) | 3.5 ms | 0.6 MB |
| Login page with 5,000 links | 87.6 ms (153.2) | 156.9 ms (208.7) | 126.1 ms (194.1) | 171.8 ms (238.3) | 26.0 ms | 0.9 MB |

Loading the model took 91.5 ms, scoring one address 0.091 ms (average of 1,000), and the service worker used 4.6 MB of
JavaScript memory. These are close to the Linux numbers.

Audit, first run:

| Project | Files | Unpacked | Total time | Code scan |
|---|---|---|---|---|
| Sample app `express_react` | 8 | under 0.01 MB | 4.9 s | done, 20 findings |
| Sample app `flask_django` | 7 | under 0.01 MB | 3.6 s | done, 17 findings |
| Sample app `clean` | 7 | under 0.01 MB | 3.4 s | done, 1 finding |
| 100 files of 5 KB | 100 | 0.47 MB | 29.0 s | done |
| 1,000 files of 5 KB | 1,000 | 4.75 MB | 153.9 s | done |
| 2,000 files of 5 KB | 2,000 | 9.49 MB | 221.1 s | **could not run: stopped after 120 s** |
| At the file limit | 5,000 | 2.35 MB | 249.7 s | done |
| At the size limit | 220 | 199.31 MB | 165.0 s | **could not run: stopped after 120 s** |

All five ZIPs that are one step over a limit were refused in under 0.5 s. 0 files were left behind everywhere.

**Second run, with the time of each step and memory** (same PC, after the script was improved):

| Project | Total | Unpack | Read and convert files | Semgrep | Delete | Other steps | Memory | Code scan |
|---|---|---|---|---|---|---|---|---|
| 100 files of 5 KB | 13.2 s | 0.1 s | 5.3 s | 7.6 s | 0.0 s | 0.1 s | 887 MB | done |
| 2,000 files of 5 KB | 179.7 s | 4.2 s | **104.6 s** | 69.7 s | 0.9 s | 0.2 s | 879 MB | done |
| At the file limit (5,000 files of 500 bytes) | 217.9 s | 9.4 s | **116.8 s** | 87.9 s | 2.3 s | 1.4 s | 877 MB | done |

The service without work used 47 MB. 0 files were left behind. Dependency checks were not selected. Memory shared by several programs is counted more than once on Windows.

- **The extra time is in "read and convert files".** This step opens every unpacked file once to check its
  text encoding, before Semgrep starts, so it does not count for the 120 seconds. It took 23 to 53 ms per file. On Linux
  it takes 0.1 s for 5,000 files. Reading 5 KB cannot take that long by itself. Antivirus software that checks each new file
  when it is first opened would explain it, but this was not tested.
- **The times vary a lot on Windows.** The same 2,000 files were stopped after 120 s in the first run and finished in
  69.7 s in the second. 100 files took 29.0 s and then 13.2 s. So a project of this size can get either result.

**Why did 5,000 tiny files finish in the first run, and 2,000 bigger ones not?** Two things take time in Semgrep: the amount
of real code and, on Windows, also the number of files. In the second run both projects finished, and the 5,000 tiny files
needed **longer** (87.9 s against 69.7 s) with a quarter of the code. Both are near the limit of 120 seconds, and the times vary a lot
from run to run. So the first result was not a fixed rule.

On Linux the number of files hardly matters. Measured there with one Semgrep process (as on Windows),
several measurements at the same time, so only the comparison counts:

| Files | Content | Size | Semgrep |
|---|---|---|---|
| 1 | one line | under 0.01 MB | 2.5 s |
| 5,000 | 100 bytes of code each | 0.26 MB | 9.1 s |
| 5,000 | 500 bytes of code each | 2.35 MB | 25.4 s |
| 500 | 5 KB of code each | 2.37 MB | 23.9 s |
| 50 | 47 KB of code each | 2.24 MB | 32.0 s |
| 2,000 | 5 KB of code each | 9.49 MB | 90.8 s |
| 2,000 | 5 KB of **comments** each | 9.79 MB | 9.0 s |

On Linux the same amount of code takes about as long in 500 files as in 5,000, and comments cost little. Our made-up files are nothing but short functions, which is a hard case.

**What this means in practice:** `node_modules`, `venv`, `.venv` and `.git` are never unpacked, and without
them a typical small project has few files. The user's real project had 8. The limits were not changed.

**The Protect script that did not go on:** it waited for an answer from the extension's service worker without a
time limit. If Chrome stops the worker at that moment, no answer ever comes. This was reproduced on Linux by stopping the
worker on purpose. That it is also what happened on Windows is likely but not confirmed: the improved script
ran there without needing a second attempt. The script now
notices a stopped worker and tries again, waits at most 30 s for any answer, shows each step, and closes
its browsers and deletes their profiles, also after an error and after Ctrl+C. A normal run took 79 s on Linux.

## Phase 9: README and demo from a clean copy (2026-12-24)

A fresh clone of the project was set up on the Linux VM with the steps of the README, then used for the tests and the demo.

| Check | Result |
|---|---|
| Install, and the version of each scanner | works: Semgrep 1.190.0, pip-audit 2.10.1 |
| Python tests | 390 passed, 3 skipped |
| Extension tests | 148 passed, 1 skipped |
| Demo of `docs/demo.md` in Chromium with the real service | works: banner on the fake login page (also in the tests), `express_react` 20 findings, `clean` 1, `express_react` with the online check 21, report downloaded |

The PowerShell commands were **not** run: the VM is Linux. In the demo, the Audit page was opened by its address
and not from the popup, and Wikipedia could not be opened because the VM has no access to it.

## Phase 9: false alarms in everyday use

For the user to fill in while browsing normally with the extension. One row per page that got
Suspicious or High Risk although it is a real, legitimate page. **No entries yet.** Also note how many
pages with a password field were visited in total, or the number of rows says nothing.

| Date | Address (without private parts) | Level | Reasons shown | What the page really is |
|---|---|---|---|---|

Pages with a password field visited in total: not recorded yet.

## Bug: files saved as UTF-16 were not read (found and fixed 2026-12-24)

**How it was found:** the user uploaded a real project on Windows. Its `requirements.txt` has
22 packages with exact versions, but every line was reported as "is an address or not a plain
package", and the Python check as "Could not run". (An earlier version of this page said 45.
That number came from the bug itself: the wrongly read file seemed to have 45 lines.)

**Cause:** PowerShell's `pip freeze > requirements.txt` writes UTF-16 with a byte order mark
(BOM). The service read every file as UTF-8. Our tests only had UTF-8 files, so they missed it.

**The same cause affected other files, and there it was worse.** Measured before the fix with
three packages, one npm package and three source files holding 7 planted problems:

| Saved as | requirements.txt | package.json and lockfile | Code scan: found of 7 | Was the gap visible? |
|---|---|---|---|---|
| UTF-8, or with Windows line endings | read | read | 7 | no gap |
| UTF-8 with BOM | read | read | 5: line 1 of `.env` and of the Python file missed | **no: "Done"** |
| UTF-16 LE or BE with BOM | could not run, wrong reason | could not run, "not readable" | 0 | code files were listed as not checked; **the `.env` file was not** |
| Windows-1252 with an accent | read | read | 4: all 3 secrets missed | **no: "Done"** |

So a secret in a UTF-16 `.env` file was missed without a message.

**Fix:**
- One function reads all project files. It takes the encoding from the BOM, else UTF-8.
- Before the code scan, files in the temporary copy are rewritten as UTF-8 with the same
  lines, because Semgrep only understands UTF-8. The user's own files are never changed.
- A file that cannot be decoded (such as UTF-16 without a BOM, or binary data) is named in the
  report with "the text cannot be decoded (save the file as UTF-8)". The check is then "Partly
  done" or "Could not run", never "Done".
- "Address or local path" is now only used for those. Other lines say what is wrong, for
  example "is not in the form name==version".
- Files are still only read as text. Nothing in them is run.

**After the fix:** all rows of the table give the same result as UTF-8: 3 packages, 1 lockfile, 7 of
7 problems. A UTF-16 project with Windows line endings was also sent to the real service with
the online checks on: all three checks finished, with one finding in each of 4 files and the
secret masked. The sample apps gave the same numbers as before (45 planted, 37 found, 1 false flag).

| Check (Linux) | Result |
|---|---|
| Python tests | 244 passed, 3 skipped (1 needs internet, 2 are for Windows only); 47 of them new |
| The new tests for this bug, on the old code | 21 fail |

**Limits that remain:** UTF-16 without a BOM is reported but not checked. In files with an old
Windows encoding, accents show as `�` in the evidence.

**After the fix, measured by the user** (Windows, Chrome, the original project, online box ticked):

| Check | Result |
|---|---|
| Code scan | done, 8 files checked |
| npm | nothing to check, no `package.json` |
| Python | done, 22 packages looked up; advisories for dnspython 2.8.0, flask 2.3.3 and werkzeug 3.1.8 |
| Findings | 6: 2 High, 4 Medium |
| `pytest` | 245 passed, 2 skipped, 75.38 s |

## Phase 8: security report (measured 2026-12-24)

| Check | Result |
|---|---|
| All Python tests on Linux | 197 passed, 3 skipped (1 needs internet, 2 are for Windows only) |
| The online test, run separately against the real registries | 1 passed |
| Extension tests (`node --test tests/*.test.js`), after the service worker fix | 144 passed, 0 failed, 1 skipped (needs local-only data) |

### Bug: the service worker did not start (found by the user, fixed)

**What the user saw** in Chrome on Windows with the first Phase 8 version: "Service worker
registration failed. Status code: 15" and "Failed to execute 'importScripts' on
'WorkerGlobalScope': This document requires 'TrustedScriptURL' assignment."

**Cause:** a mistake in our manifest, not a Windows problem. The policy had
`require-trusted-types-for 'script'; trusted-types 'none'`. It also applies to the service
worker, where it forbids the plain file names in `importScripts(...)`. The worker stopped at
its first line. **Effect: Protect showed no warning banner on any page.** The popup still
worked, because it calculates the risk level itself. The same failure was reproduced on
Linux in Chromium 159.0.8154.112.

**Why our check missed it:** it listened for errors on the pages only, not in the service
worker, and it never opened the warning demo page. The browser also lists a worker whose
script has crashed, so seeing it in the list proved nothing.

**Fix:** only those two directives were removed. The rest of the policy is unchanged.

| Measured in Chromium 159.0.8154.112 on Linux | Before the fix | After the fix |
|---|---|---|
| Service worker | not running, no function loaded | running, all files loaded, listening |
| `tests/warning_demo.html` | no banner | High Risk banner, with PayPal in the reasons |
| Tests for the worker and the banner (`tests/service_worker.test.js`) | 2 of 2 fail | 2 of 2 pass |
| `innerHTML` on the popup and the Audit page, with the line described below (third test) | not part of this test yet | refused on both |

The new test starts the real extension in an installed Chrome or Chromium. It asks the
worker for its state and functions, and needs the banner to appear. Without a browser it
fails instead of being skipped.

**Trusted Types are back, on the pages only.** The two directives are now one line in the
popup and in the Audit page instead of the manifest, so they do not reach the service worker.
(With the manifest fix alone, both pages accepted `innerHTML`, although scripts in it did not
run.) A test fails if any HTML page of the extension lacks the line or has it too late.

### Which protection applies where

| Protection | Popup | Audit page (upload and report) | Service worker | Downloaded report file | Banner on websites |
|---|---|---|---|---|---|
| Where it is set | manifest and a line in the page | manifest and a line in the page | manifest | a line in the file | not set by us: the banner is inside the website's page |
| Scripts | only our own files | only our own files | only our own files | none | our content script only adds plain text |
| Connections | our own files and `127.0.0.1:8765` | our own files and `127.0.0.1:8765` | our own files and `127.0.0.1:8765` | none | our content script makes none |
| Styles | only our own files | only our own files | does not apply | only inside the file | our own, in a closed shadow root |
| Images, frames, plugins, form sending | blocked | blocked | does not apply | blocked | does not apply |
| Being shown in a frame of another page | blocked | blocked | does not apply | not blocked | does not apply |
| Trusted Types: Chrome refuses `innerHTML` | **yes** | **yes** | **no** (it has no page to write to; it loads four fixed files) | no (it has no scripts) | no |
| Test that our code has no `innerHTML` | yes | yes | yes | yes (the code that makes it) | yes |
| Hidden characters shown as codes | no | yes | does not apply | yes | no |

The policy lets the popup and the service worker connect to the Audit service, because Chrome
has one policy for all of them. Their code does not do so: Protect makes no network calls.

**Measured by the user in Chrome on Windows:** after the fix, the errors on the extensions page
were cleared and did not come back, and the Audit link in the popup opens the Audit page. Later the
user also ran `tests/service_worker.test.js` there: it passes.

### Pages with the content security policy on

The report tests use a small stand-in for the page, so the pages were also run in a real
browser. It was repeated after each change of the policy. These are the results of the final version.

Chromium 159.0.8154.112 on the Linux VM, with the real extension and the real service. The
script of this check is not part of the project.

| Part | Result |
|---|---|
| Popup page | works: risk level, model score and page rules shown; the Audit link opens the upload page |
| Upload page | works: a normal scan, an online scan, and two refused ZIPs |
| Report | works: 41 findings of the two sample apps and two hostile files, in the right order; each severity filter showed as many findings as its count |
| Download | works: one HTML file with the same 41 findings, and the same finding text as the page |
| Policy errors on our pages and in the downloaded file | 0 |
| `innerHTML` tried on the upload page | refused by Trusted Types |
| Requests to another local port and to a website | blocked by the policy |
| A script added to the downloaded file | blocked by the file's own policy |
| Extension storage after the scans | only the service token |
| After reloading the tab | the report is gone |

**One problem was found and fixed:** the first version of the download code built a style
element in the page, and the policy blocked it with an error message. The file itself was
correct. The code no longer does this, and the check was repeated.

**Hostile text:** HTML tags in a ZIP name, a file name, a finding name and a code line, and a
text-reversing character in a ZIP name. All were shown as plain text on the page and in the
file, no script ran, and the reversing character was shown as `[U+202E]`. The service
refuses `<` and `>` in file names, so for that case the test put the names into the
service's answer. A failed code scan was also put into the answer: the headline was "No
result: nothing could be checked".

**Not measured:** the popup was opened as a page in a tab, with the test telling it which
tab to look at, because the test could not open it from the toolbar icon. The user
did this in Chrome on Windows, and its Audit link works. A real project was also scanned and its
report read there (see the section above). The download works there too.

### Limitations of the report

1. It shows at most 500 findings, and 50 per rule. The counts include the ones not shown.
2. The downloaded file holds file names and code lines. Secrets are masked by patterns, so
   one in an unusual form could still show. Look at the file before sharing it.
3. Some normal characters are also shown as codes, for example the joiners in some emoji
   and scripts, because they are invisible.
4. The versions of Semgrep and pip-audit are what the tools report. If a check does not
   finish, the report says that the version is not known.

## Phase 7: scanners and findings (measured 2026-12-24)

Measured on the Linux cloud VM (4 cores) with Python 3.13.18, semgrep 1.190.0, pip-audit
2.10.1, Node.js 22.24.0 and npm 10.9.9. For Windows, see "Windows results" below.

| Check | Result |
|---|---|
| All Python tests, online ones included | 190 passed, 58 of them new in this phase |
| Extension tests (`node --test tests/*.test.js`) | 121 passed, 0 failed, 1 skipped (needs local-only data) |

### Code scan on the sample apps

**These are three small apps we wrote ourselves, not real projects.** The numbers show
that the rules work on the patterns they were written for. They say nothing about how
many problems the scan finds in a real project. The planted flaws and our prediction for
each one were committed before any rule was written (`tests/samples/*/expected.json`,
commit `cf2b418`), but the same author wrote both.

Two vulnerable apps (Express/React with 24 planted flaws, Flask/FastAPI/Django with 21):

| Category | Planted | Expected to be found | Found | Missed | Falsely flagged |
|---|---|---|---|---|---|
| Secrets and private keys | 11 | 9 | 9 | 2 | 0 |
| Unsafe HTML | 5 | 4 | 4 | 1 | 0 |
| Dynamic execution | 7 | 5 | 5 | 2 | 0 |
| SQL built from strings | 6 | 4 | 4 | 2 | 0 |
| CORS | 5 | 5 | 5 | 0 | 0 |
| Debug mode | 2 | 2 | 2 | 0 | 0 |
| Security headers | 2 | 2 | 2 | 0 | 0 |
| Authorization | 7 | 6 | 6 | 1 | 0 |
| **Total** | **45** | **37** | **37** | **8** | **0** |

**Clean app** (look-alikes that should not be flagged): **1 false flag.** The form label
`password: "Password"` is reported as a possible secret. We kept this result and did not
change the rule to fit our own sample.

**The 8 missed flaws**, all predicted:
- a key split into two strings, and a password stored as base64
- HTML built with Flask's `render_template_string`
- a shell command in Node's `child_process.exec`, and `os.system` reached through `getattr`
- SQL put together with `join`, and SQL built in another function
- a route where any logged-in user can read any invoice (the check exists but is not enough)

**First scan against final scan:** the first full scan found 36 of the 37 at the right
line. The other one (`config.yaml`) was found but reported one line too low, because of a
bug in our line counting. That was fixed. Two masking details were also fixed (`true` was
masked like a secret, a closing quote was missing). While writing tests we also fixed the
inline-script rule, which flagged a constant text. No rule was changed to find more
planted flaws.

**Time:** 2.4 to 3.1 seconds per app over 3 runs each (7 to 8 small files). Large projects
were not measured.

### Dependency checks (online, real registries)

| Sample | Result |
|---|---|
| `lodash` 4.17.15 in `package-lock.json` | found, High (npm's rating) |
| `jinja2==2.10` in `requirements.txt` | found, Medium (pip-audit gives no severity) |
| `requests>=2.0` in `requirements.txt` | reported as "cannot audit", no exact version |

These answers come from live databases and will change over time.

### How the tools behaved (tested before we designed the checks)

| Tested | What happened | What the service does |
|---|---|---|
| `npm audit` in a project whose `.npmrc` names another registry and uses `_authToken=${SECRETENV}` | **npm sent the request to that server, with the value of the environment variable as a login token** | npm runs in an empty folder with only cleaned names and versions, a fixed registry, empty npm settings and an environment without the user's variables |
| `npm audit` without a lockfile | stops with an error (`ENOLOCK`) | "cannot audit" |
| `npm audit --package-lock-only --ignore-scripts` on a project with install scripts | no script ran, nothing was installed | these options are always used |
| `pip-audit -r` (its documentation) | works like `pip install`, which can run package code | always `--no-deps --disable-pip` |
| `pip-audit --no-deps --disable-pip` with `-e .`, `-r <address>` or `--index-url` lines | accepted without a message that these lines were not checked; `setup.py` did not run and our test server was not contacted | our own list of `name==version` lines is used; other lines are reported |
| `pip-audit` with one package without an exact version | the whole check fails | only that package is reported as "cannot audit" |
| Semgrep with a project `.semgrepignore` | the listed files were skipped without a message | the file is replaced in the temporary copy |
| Semgrep's default ignore list | skips `tests/` and `*.min.js` | switched off by the same replacement |
| `nosemgrep` comments | hide a finding by default | ignored (`--disable-nosem`) |
| Semgrep JSON without a login | the code line is replaced by "requires login" | the service reads the line itself and masks it |
| Semgrep scan with local rules, all system calls traced | 0 connection attempts | a test repeats the scan with no network at all |
| `semgrep --validate` | tries to contact semgrep.dev | never used |

### Windows results

**Measured by the user on native Windows (Python 3.13.1, Semgrep's native beta), before
the fixes below:**

| Check | Result |
|---|---|
| Sample apps (`tests/sample_apps.py`) | same as Linux: 45 planted, 37 found, 8 missed, 1 false flag in the clean app |
| `pytest` (190 tests) | 178 passed, 9 failed, 2 skipped, and 1 test with 2 errors |

**Causes.** The user's output was cut off after the first failures. The same 9 failures, 2
errors and 2 skips were then reproduced on Linux with the Windows versions of Python
3.13.1 and Semgrep 1.190.0 under Wine 9.0, using folders with the same path lengths.

| Tests | Cause | Kind |
|---|---|---|
| 8 failures: every test that needs a finished Semgrep scan (3 sample apps, hidden files, unchecked files, line ends, known secret, real scan through the service) | On Windows, Semgrep makes a socket file in its temporary folder, and the path of such a file has a small limit. Measured: a folder path of 79 characters works, 80 fails. We gave Semgrep a folder deep inside our own: 93 characters or more in the tests | **Product problem** |
| 1 failure: tools do not get the user's variables | The test searched for a path in printed text, where Windows backslashes are doubled. The variables themselves were right | Test problem |
| 2 errors, both from 1 test: too many files | pytest puts the test name in an environment variable, and the name held a whole ZIP. Windows allows 32,767 characters | Test problem |

**The product problem in practice:** the service used a 71-character folder on the user's
PC, so it was below the limit there. A Windows user name 9 characters longer would have
reached 80, and every code scan would have ended with "could not run". It would not have
been shown as a clean result.

**Fixes:** each tool now gets its own temporary folder directly in the system's one (61
characters on the user's PC), and it is always deleted. If the path is still too long, the
answer says so and how to fix it. No test was removed, skipped or made less strict; 7
were added, one of them for the exact limit (it runs on Windows only).

**After the fixes** (197 tests):

| Where | Result |
|---|---|
| Linux | 194 passed, 3 skipped (1 needs internet, 2 are for Windows only) |
| Windows Python and Semgrep under Wine: scanner and service tests (98) | 96 passed, 2 skipped (1 needs internet, 1 needs Linux) |
| Windows Python under Wine: ZIP tests (55, not changed) | 55 passed |
| The user's Windows PC, measured later with the 247 tests of the UTF-16 fix | 245 passed, 2 skipped |

Wine is not Windows. It has no support for this kind of socket file, so a small stand-in
was used for it; the length limit itself is in Semgrep's own program and was not changed.

**Still not tested on Windows:** npm audit against the real registry (pip-audit and an upload
from Chrome worked, see the UTF-16 section above), and the WSL steps.

### Limitations

1. **Static analysis cannot find every vulnerability.** A result without findings is not a
   guarantee that a project has no security problems. The answer and the page say so.
2. **It cannot find:** wrong business logic, one user reading another user's data, checks
   that exist but are wrong, problems that need several files to see, settings in hosting,
   proxies or CDNs, and anything that only shows while the app runs.
3. **Values are not followed far.** SQL strings are followed inside one function only.
   For HTML and `eval` the scan does not know if the value comes from a user.
4. **"Missing" findings (headers, authorization) are low confidence.** They only mean
   that nothing was visible in that file.
5. **Only JavaScript, TypeScript and Python are understood as code.** Scripts inside HTML
   files are only searched as text, and only for `innerHTML`, `outerHTML` and
   `document.write`. Vue and Svelte files are skipped.
6. **Masking uses patterns.** A secret in an unusual form could still show in the evidence
   line of another finding. The evidence only goes to the user's own page.
7. **Dependencies:** only `package-lock.json`/`npm-shrinkwrap.json` and exact `==` versions
   in requirements files. If a project uses several versions of one npm package, some
   advisories may not apply to each version (the finding says so).
8. **Private package names** are sent to npmjs.org and pypi.org when the online check is
   selected. The page says so before the user agrees.
9. **Limits:** files over 1 MB, or slower than 10 seconds per rule, are listed as not
   fully checked. After 120 seconds the code scan stops and reports no result. At most 500
   findings, and 50 per rule, are returned; the number left out is reported.

## Phase 6: ZIP upload and extraction (measured 2026-12-24)

No security scanning exists yet, so there are no scan results here.

Measured on the Linux cloud VM with Python 3.13.18, fastapi 0.168.4, uvicorn 0.58.0 and
headless Chromium. **Not yet run on Windows.**

| Check | Result |
|---|---|
| All Python tests (`python -m pytest tests/`) | 132 passed, 88 of them new in this phase |
| Extension tests (`node --test tests/*.test.js`) | 121 passed, 0 failed, 1 skipped (needs local-only data) |

What the new tests cover:
- **Rejected ZIPs:** `../` paths, absolute paths, symlinks and special files, a zip bomb
  (under 20 KB, expands to 10 MB), a bomb that declares a false size, 5,001 files, more
  than 50,000 entries, an upload of 50 MB + 1 byte, encrypted, damaged and overlapping
  entries, clashing names. The 200 MB total was tested with a smaller configured limit,
  not with 200 MB of real data.
- **Cleanup:** the temporary folder is gone after an accepted, rejected, failed or
  dropped upload.
- **Callers:** wrong or missing `Origin`, wrong `Host`, wrong or missing token are
  refused before the upload is read.
- **Privacy:** a planted secret never appears in logs or answers, also when the service
  has an unexpected error.
- **Network:** the service opened no connections while handling an upload.

Checked in Chromium with the real extension and service:

| Check | Result |
|---|---|
| Upload button without / with consent | disabled / enabled |
| Valid ZIP, and a valid 49 MB ZIP | accepted |
| `../` ZIP and zip bomb | rejected with the reason |
| Wrong token, service not running | clear message for each |
| Another website calling the service, even with the right token | blocked by the browser |
| Host permission `http://127.0.0.1:8765/*` (narrowed to one port) | port 8765 allowed, port 8766 blocked |

### Limitations

1. **Other programs on the same computer are not kept out.** The `Origin` check and the
   token stop websites and other extensions. A program already running under the same
   user account can read the token file (`.browseshield/audit_token` in the user folder)
   and send any `Origin` it likes, so it can call the service. It could also read the
   temporary folder during a check.
2. **A forced stop can leave files behind.** If the service is killed or the computer
   loses power during a check, the temporary folder stays until the service is next
   started at least one hour later.
3. **Deleted means a normal file delete.** The disk is not overwritten.
4. **Skipped content is not checked:** `node_modules`, `.git`, `venv`, `.venv`, `__pycache__`,
   `dist` and `build` at any depth, and file types not on the allowed list. A project
   that keeps its own source in a folder called `build` or `dist` is not covered there.

## Phase 5: risk levels, reasons and on-page warning (measured 2026-12-24)

### Brand look-alike check: tuning on the training split

`extension/brand.js` (30 brands; method in docs/features.md section 9). The limits and
the official-domain lists were set on the **training split only** (3,514 legitimate,
3,475 phishing URLs).

| Training split | Legitimate URLs where it fires | Phishing URLs where it fires |
|---|---|---|
| First version | 18 of 3,514 (0.51%) | 240 of 3,475 (6.91%) |
| After tuning | 0 of 3,514 | 230 of 3,475 (6.62%) |

The 18 legitimate hits and the changes made for them:
- 9 Google pages on country domains (`google.us`, `google.ht`, `google.nu`): added to
  Google's official list. Google has many more country domains than the list holds.
- 5 pages on `cloud.vast.ai`, `idp.cloud.vwgroup.com` and `login.inform-cloud.io`:
  "cloud" is one edit from the key `icloud`. `icloud` now gets no edit-distance match.
- 4 pages on `paypay-bank.co.jp`: **PayPay** (a Japanese payment company) is one letter
  from PayPal. PayPay's hosts (`paypay.ne.jp`, `paypay-bank.co.jp`, `paypay-card.co.jp`,
  `paypay-sec.co.jp`) are listed as a different company and never matched to PayPal. A
  similar clash can exist for other brands and has not been checked beyond this data.

The tuning removed 10 phishing hits as well (240 to 230).

**Validation split** (1,230 legitimate, 1,571 phishing):

| Validation split | Legitimate URLs where it fires | Phishing URLs where it fires |
|---|---|---|
| With the training-tuned lists | 4 of 1,230 (0.33%) | 73 of 1,571 (4.65%) |
| After adding 2 Amazon domains | 0 of 1,230 | 73 of 1,571 (4.65%) |

The 4 validation hits were all on Amazon's own sites: `pear.amazonwebservices.com` and
three login pages on `*.auth.<region>.amazoncognito.com`. Because these domains belong
to Amazon, `amazoncognito.com` and `amazonwebservices.com` were added to Amazon's
official list **after seeing the validation hits**. The second row and the "after" numbers
below are therefore **slightly optimistic**. Both sets are kept here.

### Combined scoring on validation data (address-based signals only)

`ml/notebooks/risk_evaluation.ipynb` runs the real `brand.js` and `scorer.js` through
`node`. **The test set is not scored.**

**This measures address-based signals only.** The dataset holds URLs, not page HTML, so
only the model probability, the brand look-alike address check and the IP host rule can
be measured. The page signals (password field, cross-site form, hidden iframe, external
links, brand named on the page) count as not fired. In the extension they can only add
indicators.

**The IP host rule could not be measured:** the dataset has 0 URLs with an IP host (0 of
12,000 in either class). It is covered only by unit tests (`tests/scorer.test.js`,
`tests/rules_test.html`).

Probabilities come from models that did not see the URL's domain, as in Phase 4: the
validation split (model trained on the training split) and out-of-fold (grouped 5-fold
over train + validation). Cut-offs: model high 0.908, model medium 0.729. The
out-of-fold numbers include the training split, where the brand lists were tuned, and
both cut-offs came from data that includes the validation split, so both views may be
slightly optimistic.

Level counts:

| | Lists | Legitimate: lowest / Suspicious / High Risk | Phishing: lowest / Suspicious / High Risk |
|---|---|---|---|
| Validation split | training-tuned | 1,221 / 5 / 4 (of 1,230) | 1,085 / 438 / 48 (of 1,571) |
| Validation split | + 2 Amazon domains | 1,225 / 5 / 0 | 1,085 / 438 / 48 |
| Out-of-fold | training-tuned | 4,693 / 48 / 3 (of 4,744) | 3,089 / 1,788 / 169 (of 5,046) |
| Out-of-fold | + 2 Amazon domains | 4,697 / 47 / 0 | 3,089 / 1,788 / 169 |

False-positive rate (legitimate URLs flagged) and recall (phishing URLs flagged):

| | Lists | FPR, Suspicious or higher | Recall, Suspicious or higher | FPR, High Risk | Recall, High Risk |
|---|---|---|---|---|---|
| Validation, scorer | training-tuned | 0.73% (9) | 30.94% | 0.33% (4) | 3.06% |
| Validation, scorer | + 2 Amazon domains | 0.41% (5) | 30.94% | 0% (0) | 3.06% |
| Validation, model alone (p >= 0.908) | | 0.41% (5) | 27.50% | 0% (cannot) | 0% (cannot) |
| Out-of-fold, scorer | training-tuned | 1.08% (51) | 38.78% | 0.06% (3) | 3.35% |
| Out-of-fold, scorer | + 2 Amazon domains | 0.99% (47) | 38.78% | 0% (0) | 3.35% |
| Out-of-fold, model alone | | 0.99% (47) | 34.34% | 0% (cannot) | 0% (cannot) |

By group, Suspicious or higher, with the Amazon domains added (training-tuned lists in
brackets):

| | Validation | Out-of-fold |
|---|---|---|
| FPR, legitimate homepages | 1.67% of 240 (2.08%) | 1.31% of 918 (1.42%) |
| FPR, legitimate inner pages | 0.10% of 990 (0.40%) | 0.91% of 3,826 (0.99%) |
| Recall, phishing bare domain | 40.93% of 193 | 53.49% of 860 |
| Recall, phishing with path | 29.54% of 1,378 | 35.76% of 4,186 |

What this says:
- From the address alone, the scorer flags about 31% (validation) to 39% (out-of-fold)
  of phishing URLs while flagging under 1% of legitimate ones. The brand check adds 3.4
  (validation) and 4.4 (out-of-fold) recall points over the model alone.
- High Risk from the address alone needs a brand look-alike plus model medium, so it is
  rare (about 3% of phishing). Most High Risk results need page signals, which this data
  cannot show.
- Before the Amazon fix, every legitimate High Risk result came from the brand check
  firing on Amazon's own login pages. A brand-list gap turns directly into the strongest
  warning, so the lists matter.

### Demonstration: 40 captured pages (not a benchmark)

**These 40 pages are a demonstration, not a benchmark.** They are too few for rates, and
the phishing pages are **not a random sample**: Common Crawl only captures pages its
crawler found and was allowed to fetch, and we kept only captures taken after the URL
appeared in OpenPhish.

**Source:** Common Crawl CC-MAIN-2026-51 (captures 2026-12-01 to 2026-12-14).
`python ml/build_dataset.py phish-captures` then `demo-pages`. The list of URLs and
capture ids (WARC file, offset, length) is committed in `ml/data/demo_pages.csv`. **The
captured pages themselves are not committed.**

- **Phishing:** 22,912 OpenPhish URLs first seen 2026-11-01 to 2026-12-14 were looked up.
  The crawl had 226 index entries for them; 122 URLs were captured (status 200, HTML)
  after they were first seen. **Only 5 of the 122 have a password input in the captured
  HTML.** Following your decision, the 20 are those 5 plus 15 of the others, drawn with
  seed 42, one per host.
- **Legitimate:** walking the Tranco list by rank, the first 10 domains with a captured
  login page (`/login`, `/signin`, …) and the next 10 with a homepage capture. **None of
  the 10 login pages has a password input in its captured HTML** either.

**Method:** each saved page was opened in headless Chromium 158 with the unpacked
extension, under its captured URL. Page JavaScript was turned off for the web page only
(the extension still ran), every request except the page itself was blocked, and the
browser used a dead proxy, so nothing reached the internet. The level and reasons were
read from the popup. The banner was checked on the page. The runner is a Playwright
script outside the repository (Playwright is not a project dependency).

**Finding: most captured phishing pages build their login form with JavaScript.** Of the
81 distinct phishing page files saved in the first fetch (some of the 122 URLs share a
capture), 75 contain scripts, 21 contain a `<form>`, 19 contain the word "password", and
only 5 have a password input in the HTML. With JavaScript off, the offline run cannot see those forms.
The same holds for the 10 legitimate login pages. The real extension runs in a live
browser, where these scripts do run, and it checks again when a password field gets
focus, so the offline run shows less than the extension would.

**The 15 phishing pages that cannot show the banner** are rows 6 to 20 below. The banner
is shown only on Suspicious or High Risk pages **with a password field** (PRD P7), and
these captures have no password input in their HTML. Their login forms, if any, are built
by JavaScript, which was off. Their level and reasons in the popup are still shown.

| # | Kind | Page (phishing addresses defanged) | Password input in HTML | Model score | Rules fired | Level in popup | Banner |
|---|---|---|---|---|---|---|---|
| 1 | Phishing | `hxxps://all-music-spotify-vnzx[.]netlify[.]app/` | yes | 0.982 | password_field | Suspicious | yes |
| 2 | Phishing | `hxxps://googlesupportt[.]netlify[.]app/` | yes | 0.494 | password_field, brand_lookalike, brand_content | High Risk | yes |
| 3 | Phishing | `hxxps://moonstream-instagram-com[.]vercel[.]app/` | yes | 0.966 | password_field, brand_lookalike, brand_content | High Risk | yes |
| 4 | Phishing | `hxxps://outlook-8[.]onrender[.]com/` | yes | 0.766 | password_field, brand_lookalike, brand_content | High Risk | yes |
| 5 | Phishing | `hxxps://365bet227[.]com/` | yes | 0.964 | password_field | Suspicious | yes |
| 6 | Phishing | `hxxps://instagram-zeta[.]vercel[.]app/` | no | 0.827 | brand_lookalike, brand_content | High Risk | no |
| 7 | Phishing | `hxxps://instagram-12[.]blogspot[.]com/` | no | 0.953 | brand_lookalike, brand_content | High Risk | no |
| 8 | Phishing | `hxxps://boost-coinbase-verify[.]web[.]app/` | no | 0.972 | brand_lookalike, brand_content | High Risk | no |
| 9 | Phishing | `hxxps://prestamo-santander-cliente[.]vercel[.]app/` | no | 0.982 | hidden_iframe | Suspicious | no |
| 10 | Phishing | `hxxp://365e06[.]com/` | no | 0.985 | none | Suspicious | no |
| 11 | Phishing | `hxxps://usps-vmts[.]azurewebsites[.]net/` | no | 0.864 | none | No significant threat detected | no |
| 12 | Phishing | `hxxps://trezorsuite-app[.]gitbook[.]io/us` | no | 0.944 | none | Suspicious | no |
| 13 | Phishing | `hxxp://livepackagetracking[.]com/usps-tracking/` | no | 0.953 | none | Suspicious | no |
| 14 | Phishing | `hxxps://roblox[.]com[.]ss/users/643208279/profile` | no | 0.382 | hidden_iframe, brand_lookalike, brand_content | Suspicious | no |
| 15 | Phishing | `hxxps://www[.]facebookpage-noreplycenter[.]com/` | no | 0.845 | brand_lookalike | High Risk | no |
| 16 | Phishing | `hxxps://ledgrr-start-info[.]gitbook[.]io/us` | no | 0.979 | none | Suspicious | no |
| 17 | Phishing | `hxxps://instagramsupporte[.]vercel[.]app/` | no | 0.559 | brand_lookalike, brand_content | Suspicious | no |
| 18 | Phishing | `hxxps://facebook-pt[.]blogspot[.]com/` | no | 0.786 | brand_lookalike, brand_content | High Risk | no |
| 19 | Phishing | `hxxps://facebook-space[.]blogspot[.]com/` | no | 0.864 | brand_lookalike, brand_content | High Risk | no |
| 20 | Phishing | `hxxps://xfinityloggingin[.]weebly[.]com/` | no | 0.536 | none | No significant threat detected | no |
| 21 | Legit login | `https://zoom.us/signin` | no | 0.838 | none | No significant threat detected | no |
| 22 | Legit login | `https://www.roblox.com/login?returnUrl=https%…` | no | 0.146 | hidden_iframe | No significant threat detected | no |
| 23 | Legit login | `https://t.me/Login` | no | 0.855 | none | No significant threat detected | no |
| 24 | Legit login | `https://sentry.io/auth/login/` | no | 0.513 | none | No significant threat detected | no |
| 25 | Legit login | `https://www.dropbox.com/login` | no | 0.485 | none | No significant threat detected | no |
| 26 | Legit login | `https://www.duckdns.org/login?generateRequest…` | no | 0.377 | form_cross_domain | No significant threat detected | no |
| 27 | Legit login | `https://archive.org/login/` | no | 0.806 | none | No significant threat detected | no |
| 28 | Legit login | `https://discord.com/login` | no | 0.822 | none | No significant threat detected | no |
| 29 | Legit login | `https://www.criteo.com/login/` | no | 0.508 | hidden_iframe | No significant threat detected | no |
| 30 | Legit login | `https://www.zendesk.com/login/` | no | 0.534 | hidden_iframe | No significant threat detected | no |
| 31 | Legit homepage | `https://www.cloudflare.com/` | no | 0.167 | none | No significant threat detected | no |
| 32 | Legit homepage | `https://www.youtube.com/` | no | 0.089 | hidden_iframe | No significant threat detected | no |
| 33 | Legit homepage | `https://www.apple.com/` | no | 0.040 | none | No significant threat detected | no |
| 34 | Legit homepage | `https://github.com/` | no | 0.171 | none | No significant threat detected | no |
| 35 | Legit homepage | `https://www.wikipedia.org/` | no | 0.138 | none | No significant threat detected | no |
| 36 | Legit homepage | `https://www.bing.com/` | no | 0.023 | none | No significant threat detected | no |
| 37 | Legit homepage | `https://www.whatsapp.com/` | no | 0.091 | none | Not measured (see below) | no |
| 38 | Legit homepage | `https://www.icloud.com/` | no | 0.044 | none | No significant threat detected | no |
| 39 | Legit homepage | `https://wordpress.org/` | no | 0.253 | hidden_iframe | No significant threat detected | no |
| 40 | Legit homepage | `https://www.adobe.com/` | no | 0.040 | none | No significant threat detected | no |

Summary of what was measured:
- **Phishing (20):** 9 High Risk, 9 Suspicious, 2 No significant threat detected. All 5
  pages with a password input showed the banner.
- **Legitimate (20):** 19 No significant threat detected. 1 not measured: the captured
  `www.whatsapp.com` page redirects to itself when JavaScript is off, so in the offline
  run it kept reloading and the popup could not read its rules.
- **Misses:** rows 11 and 20 copy USPS and Xfinity, which are not in the 30-brand list,
  and their model scores (0.864, 0.536) are below 0.908.
- **Flagged by the model score, no brand match:** rows 1, 5, 9, 10, 12, 13 and 16 (row 9
  also has a hidden iframe). Rows 1, 9, 12, 13 and 16 copy Spotify, Santander, Trezor,
  USPS and Ledger, which are not in the list.
- **Legitimate login pages with high model scores:** `zoom.us/signin` (0.838),
  `t.me/Login` (0.855), `discord.com/login` (0.822) and `archive.org/login/` (0.806) are
  at model medium. They stay at the lowest level because no rule fired, which is the
  intended effect of not letting model medium flag a page alone.

Example reason lines (row 3, High Risk):
"The address uses the name Instagram but is not an official Instagram site." /
"The page mentions Instagram, but this is not an official Instagram site, and it asks for
a password." / "The address is very similar to known phishing addresses (model score
0.97)." / "This page asks for a password."

## Phase 4: model in the extension (measured 2026-12-24)

### Parity: `model.js` vs. scikit-learn

`extension/model.js` walks the 100 trees in `extension/model/model.json` and averages
the leaf probabilities. `tests/model.test.js` (`node --test`) computes features from
each URL with `features.js` and compares the result with scikit-learn's `predict_proba`.
The URLs come from the test set but are used only for this comparison, not to measure
accuracy.

| Check | URLs | Features equal | Largest probability difference | Labels that differ at 0.5 |
|---|---|---|---|---|
| Committed fixture `tests/fixtures/model_parity.json` (25 legitimate, 25 phishing, seed 42) | 50 | 50 / 50 | 3.3 × 10⁻¹⁶ | 0 |
| All exported test URLs (local data only, skipped in a fresh clone) | 2,210 | 2,210 / 2,210 | 3.3 × 10⁻¹⁶ | 0 |

The test tolerance is 1 × 10⁻⁹. The 50 fixture probabilities range from 0.0169 to 0.9974.
The model file was moved from `ml/model/` to `extension/model/` and is byte-for-byte the
Phase 3 file (2,012,810 bytes).

### Inference time in the extension

Measured with the unpacked extension in headless Chromium 158.0.8127.88 (Playwright,
4-core Intel Xeon at 2.30 GHz, Linux cloud VM). The popup was opened 50 times. Each open
reads and parses `model.json` again, as in real use. Times come from `performance.now()`,
which has 0.1 ms resolution in extension pages.

| Step | Median | 95th percentile | Min / max |
|---|---|---|---|
| Load model (fetch from the extension package + JSON parse), per popup open | 24.05 ms | 31.6 ms | 19.1 / 34.4 ms |
| One prediction in the popup (first call after load) | 0.3 ms | 2.0 ms | |

After the model is loaded and the code has warmed up, predicting all 2,210 test URLs in
one loop took 0.013 to 0.016 ms per URL (10 passes). Feature extraction plus prediction
for the 2,210 URLs took 52.7 ms in total (about 0.024 ms per URL).
These numbers are for this VM. A Windows PC will differ. Its values appear in the
popup and in the popup's console ("BrowseShield AI model load took … ms").

**Measured by the user in Chrome on Windows (2026-12-24):** one popup open per site,
values as shown in the popup. Sites are written as the user reported them.

| Site | Model load | Prediction | Phishing probability (raw) |
|---|---|---|---|
| google.com | 47.7 ms | 0.30 ms | 0.114 |
| anits.org | 55.2 ms | 0.90 ms | 0.078 |
| glassdoor.co.in | 36.4 ms | 1.40 ms | 0.355 |
| gorlegnanesh.in | 42.7 ms | 0.40 ms | 0.152 |
| codoilio.com/login | 57.9 ms | 0.50 ms | 0.184 |

A web page could not fetch `chrome-extension://<id>/model/model.json` ("Failed to fetch"),
because the file is not in `web_accessible_resources`.

### Threshold analysis (validation data only, test set not scored)

`ml/notebooks/threshold_analysis.ipynb`. A URL is labeled phishing when
`probability >= cut-off`. Two sets of probabilities, each from a model that did not see
the URL's domain:

- **Validation split:** shipped settings (100 trees, max_depth 12, seed 42) trained on
  the training split only (3,514 legitimate, 3,475 phishing), scored on the validation
  split (1,230 legitimate, 1,571 phishing). The shipped model itself was trained on
  train + validation, so its own validation scores would be in-sample.
- **Out-of-fold (OOF):** grouped 5-fold cross-validation over train + validation
  (4,744 legitimate, 5,046 phishing), grouped by `site_domain`, max_depth 12. Fold sizes
  2,393 / 1,955 / 1,732 / 1,589 / 2,121.

The notebook rebuilds the Phase 3 split and checks that its test rows equal
`test_set.csv`, then drops them without scoring. It also reproduces the Phase 3
validation F1 for depth 12 (0.8475).

| Cut-off | Validation FPR (FP / 1,230) | Validation recall | OOF FPR (FP / 4,744) | OOF recall |
|---|---|---|---|---|
| 0.05 | 74.31% (914) | 99.30% | 75.25% (3,570) | 99.68% |
| 0.10 | 63.58% (782) | 98.28% | 61.42% (2,914) | 98.99% |
| 0.15 | 53.90% (663) | 97.20% | 51.10% (2,424) | 97.96% |
| 0.20 | 42.03% (517) | 95.23% | 40.60% (1,926) | 96.41% |
| 0.25 | 35.61% (438) | 93.63% | 33.96% (1,611) | 95.05% |
| 0.30 | 28.78% (354) | 91.98% | 28.48% (1,351) | 93.08% |
| 0.35 | 23.98% (295) | 90.01% | 24.07% (1,142) | 91.42% |
| 0.40 | 21.06% (259) | 87.84% | 20.78% (986) | 89.46% |
| 0.45 | 17.97% (221) | 85.42% | 17.92% (850) | 86.96% |
| 0.50 | 14.55% (179) | 81.92% | 15.43% (732) | 83.91% |
| 0.55 | 11.63% (143) | 77.91% | 12.35% (586) | 79.65% |
| 0.60 | 8.94% (110) | 73.52% | 9.80% (465) | 75.39% |
| 0.65 | 6.50% (80) | 68.36% | 7.78% (369) | 71.15% |
| 0.70 | 4.55% (56) | 61.74% | 5.71% (271) | 66.53% |
| 0.75 | 3.01% (37) | 55.06% | 4.43% (210) | 60.48% |
| 0.80 | 1.95% (24) | 48.38% | 3.16% (150) | 54.06% |
| 0.85 | 0.89% (11) | 39.27% | 2.13% (101) | 45.72% |
| 0.90 | 0.41% (5) | 29.60% | 1.22% (58) | 36.27% |
| 0.95 | 0.24% (3) | 16.61% | 0.40% (19) | 24.95% |

Lowest cut-off with FPR at or below the target (every distinct probability tried):

| Target FPR | Source | Cut-off | False positives it rests on | FPR | Recall |
|---|---|---|---|---|---|
| 1% | Validation split | 0.8442 | 12 of 1,230 | 0.98% | 40.42% (635 / 1,571) |
| 1% | OOF, 5 folds | 0.9080 | 47 of 4,744 | 0.99% | 34.34% (1,733 / 5,046) |
| 5% | Validation split | 0.6810 | 61 of 1,230 | 4.96% | 64.54% (1,014 / 1,571) |
| 5% | OOF, 5 folds | 0.7293 | 237 of 4,744 | 5.00% | 63.34% (3,196 / 5,046) |

What this says:
- The model alone cannot reach a low false-positive rate without losing most of its
  recall: at about 1% FPR it finds 34% to 40% of phishing URLs; at about 5%, 63% to 65%.
- The two sources disagree on the 1% cut-off (0.844 vs. 0.908). The validation figure
  rests on only 12 false positives, so one legitimate URL more or less moves it. The OOF
  figure rests on 47 and covers 3.9 times as many legitimate URLs, so it is the steadier
  of the two. Neither has been checked on the test set.
- The max_depth (12) was chosen on the validation split in Phase 3, and that split is
  also part of both analyses here, so both may be slightly optimistic.
- These cut-offs are for the model score alone. Phase 5 combines it with page rules.

### Extra check: model without `is_https` (validation data only)

Trained on the training split only; max_depth chosen by validation F1 from
{8, 12, 16, None} for both models (both chose 12). Validation F1 by depth: all 18
features 0.8417 / 0.8475 / 0.8465 / 0.8430; without `is_https` 0.8321 / 0.8384 / 0.8336 /
0.8252. (Depth None gives 0.8430 here vs. 0.8428 in Phase 3 because this notebook labels
a probability of exactly 0.5 as phishing; scikit-learn's `predict` labels it legitimate.)

| Validation, cut-off 0.5 | All 18 features | Without `is_https` |
|---|---|---|
| Precision | 0.8779 | 0.8737 |
| Recall | 0.8192 | 0.8059 |
| F1 | 0.8475 | 0.8384 |
| FPR | 14.55% (179) | 14.88% (183) |
| FPR, legitimate homepages | 13.33% | 12.08% |
| FPR, legitimate inner pages | 14.85% | 15.56% |
| Recall, phishing bare domain | 75.65% | 74.09% |
| Recall, phishing with path | 82.80% | 81.49% |

| Lowest cut-off for target FPR | All 18: cut-off, recall | Without `is_https`: cut-off, recall |
|---|---|---|
| 1%, validation (12 FP of 1,230) | 0.8442, 40.42% | 0.8833, 27.05% |
| 1%, OOF (47 FP of 4,744) | 0.9080, 34.34% | 0.9108, 32.32% |
| 5%, validation (61 FP of 1,230) | 0.6810, 64.54% | 0.6781, 64.86% |
| 5%, OOF (237 FP of 4,744) | 0.7293, 63.34% | 0.7372, 61.47% |

What this says: removing `is_https` lowers validation F1 by 0.009 and recall by 1.3
points at cut-off 0.5. At 5% FPR, recall is 0.3 points higher on the validation split
and 1.9 points lower out-of-fold. At 1% FPR the validation split shows a large drop
(40.42% to 27.05%), but OOF shows only 2 points (34.34% to 32.32%); with 12 false
positives behind the validation figure, the OOF figure is more trustworthy. So the model
does not depend on `is_https` as much as the Phase 3 importance ranking suggested;
other features carry most of the same signal. **The shipped model is unchanged** (all
18 features).

## Phase 3: dataset and baseline model, version 2 (measured 2026-12-22)

**Setup:** dataset version 2 (`docs/dataset.md`): 6,000 legitimate and 6,000 phishing
URLs, with the same bare-domain share (19.38%) in both classes. The numbers come from
`ml/notebooks/train_baseline.ipynb` (committed with its outputs) and
`ml/export_model.py`, run with scikit-learn 1.10.0, pandas 3.0.5, numpy 2.5.3 and
Python 3.13, random seed 42.

Label 1 = phishing. Precision, recall and F1 are for the phishing class. False-positive
rate (FPR) = legitimate URLs labeled phishing ÷ all legitimate URLs. "Homepage" or
"bare domain" = path `/`, no query, no fragment. The decision threshold is 0.5 and was
not tuned.

### Checks before training

| Check | Result |
|---|---|
| `tests/test_features.py` (17 shared fixture URLs, normalizer cases, constants identical to `features.js`) | 44 passed |
| Python vs. JavaScript (`extension/features.js` run in Node) on every dataset URL | 12,000 URLs, **0 mismatches** |
| `normalize_url` vs. Chromium `new URL().href` on every collected URL | 428,175 compared, 428,175 agree |

### Protocol: train / validation / test by domain

Two `GroupShuffleSplit`s by `site_domain` (20% test, then 25% of the rest as validation).
**0** site domains are shared between any two sets.

| | Train | Validation | Test |
|---|---:|---:|---:|
| Legitimate | 3,514 | 1,230 | 1,256 |
| Phishing | 3,475 | 1,571 | 954 |
| Site domains | 2,841 | 948 | 948 |
| Bare-domain share, legitimate | 19.29% | 19.51% | 19.51% |
| Bare-domain share, phishing | 19.19% | 12.29% | 31.76% |

Splitting by domain moves whole site domains, so the shares are not equal in every
split. The test set has a higher bare-domain share among phishing URLs (31.76%) than
the dataset as a whole.

1. **Choices on validation only.** For each feature set, 100 trees were trained on
   the training set with max_depth 8, 12, 16 or no limit and scored by F1 on the
   validation set. The best depth was kept.
2. **Final models** were trained on train + validation with the chosen depths.
3. **The test set was used once**, in one notebook cell, after all choices were fixed.

Validation F1 (training set → validation set):

| Feature set | depth 8 | depth 12 | depth 16 | no limit | Chosen |
|---|---:|---:|---:|---:|---:|
| All 18 features | 0.8417 | **0.8475** | 0.8465 | 0.8428 | 12 |
| Without `url_length`, `path_length` | 0.8229 | 0.8553 | **0.8560** | 0.8369 | 16 |
| Only `url_length`, `path_length` | **0.7183** | 0.6915 | 0.6848 | 0.6884 | 8 |
| Without `url_length`, `path_length`, `path_depth`, `host_length` | 0.7775 | **0.7803** | 0.7753 | 0.7679 | 12 |

### Test-set results (2,210 URLs: 1,256 legitimate, 954 phishing)

| Model | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|
| Rule-only baseline | 0.6172 | 0.7328 | 0.1782 | 0.2867 | 0.0494 |
| **Random Forest, all 18 features** | **0.8561** | **0.8362** | **0.8291** | **0.8326** | **0.1234** |
| Random Forest without `url_length`, `path_length` | 0.8520 | 0.8209 | 0.8407 | 0.8307 | 0.1393 |
| Random Forest with only `url_length`, `path_length` | 0.7253 | 0.6651 | 0.7327 | 0.6973 | 0.2803 |
| Random Forest without `url_length`, `path_length`, `path_depth`, `host_length` | 0.8213 | 0.8061 | 0.7715 | 0.7884 | 0.1409 |

The rule-only baseline was fixed before any data was seen: phishing if `host_is_ip` = 1,
or `has_at_symbol` = 1, or `num_suspicious_keywords` ≥ 1, or `num_subdomains` ≥ 3.

### Homepages vs. inner pages (test set)

Test groups: 245 legitimate homepages, 1,011 legitimate inner pages, 303 bare-domain
phishing URLs, 651 phishing URLs with a path, query or fragment.

| Model | FPR on legitimate homepages | FPR on legitimate inner pages | Recall on bare-domain phishing | Recall on phishing with a path |
|---|---:|---:|---:|---:|
| Rule-only baseline | 1.22% (3/245) | 5.84% (59/1,011) | 13.53% (41/303) | 19.82% (129/651) |
| **Random Forest, all 18 features** | **12.65% (31/245)** | **12.27% (124/1,011)** | **80.53% (244/303)** | **84.02% (547/651)** |
| Without `url_length`, `path_length` | 12.24% (30/245) | 14.34% (145/1,011) | 78.55% (238/303) | 86.64% (564/651) |
| Only `url_length`, `path_length` | 15.92% (39/245) | 30.96% (313/1,011) | 76.90% (233/303) | 71.58% (466/651) |
| Without all four length/path-shape features | 19.59% (48/245) | 12.76% (129/1,011) | 85.48% (259/303) | 73.27% (477/651) |

**Constructed homepages** (`https://<domain>/` for the 377 sampled Tranco domains whose
site is in the test set; **built by the notebook, not collected**): the final model
labels 5.57% (21 of 377) as phishing.

Confusion matrices (test set):

| Model | TN (legit → legit) | FP (legit → phishing) | FN (phishing → legit) | TP (phishing → phishing) |
|---|---:|---:|---:|---:|
| Rule-only baseline | 1,194 | 62 | 784 | 170 |
| Random Forest, all 18 features | 1,101 | 155 | 163 | 791 |
| Without `url_length`, `path_length` | 1,081 | 175 | 152 | 802 |
| Only `url_length`, `path_length` | 904 | 352 | 255 | 699 |
| Without all four length/path-shape features | 1,079 | 177 | 218 | 736 |

### Feature importances (final model, all 18 features)

Permutation importance = drop in test-set F1 when one feature is shuffled (10 repeats,
mean ± std). Impurity importance comes from training and adds up to 1.

| Feature | Permutation (F1 drop) | Impurity |
|---|---:|---:|
| `is_https` | 0.0566 ± 0.0051 | 0.0725 |
| `host_length` | 0.0365 ± 0.0049 | 0.1656 |
| `num_hyphens` | 0.0292 ± 0.0027 | 0.0728 |
| `num_digits_host` | 0.0284 ± 0.0048 | 0.0955 |
| `num_hyphens_host` | 0.0283 ± 0.0046 | 0.1182 |
| `num_subdomains` | 0.0266 ± 0.0040 | 0.0338 |
| `path_depth` | 0.0196 ± 0.0048 | 0.0854 |
| `num_dots` | 0.0103 ± 0.0022 | 0.0315 |
| `num_digits_url` | 0.0098 ± 0.0029 | 0.0499 |
| `num_suspicious_keywords` | 0.0071 ± 0.0020 | 0.0137 |
| `num_query_params` | 0.0042 ± 0.0021 | 0.0231 |
| `has_at_symbol` | 0.0034 ± 0.0007 | 0.0054 |
| `num_special_chars` | 0.0014 ± 0.0027 | 0.0273 |
| `path_length` | 0.0008 ± 0.0058 | 0.1120 |
| `host_is_ip` | 0.0000 ± 0.0000 | 0.0000 |
| `has_port` | −0.0000 ± 0.0001 | 0.0008 |
| `has_double_slash_path` | −0.0000 ± 0.0001 | 0.0005 |
| `url_length` | −0.0003 ± 0.0052 | 0.0920 |

### What the numbers say

Median lengths per class (whole dataset): legitimate URL 57, path 25, host 16;
phishing URL 45, path 11, host 22.

- **The homepage bias from version 1 is largely gone on this test set.** The FPR on
  legitimate homepages fell from 62.11% to 12.65%, about the same as on inner pages
  (12.27%). Constructed homepages: from 86.19% to 5.57%. Recall is similar for
  bare-domain phishing (80.53%) and phishing with a path (84.02%).
- **Length:** removing `url_length` and `path_length` changes test F1 only from 0.8326
  to 0.8307, and their permutation importance is about zero. Length alone still
  carries signal (F1 0.6973), but the full model no longer depends on it. Removing
  all four length and path-shape features lowers F1 to 0.7884, and raises the
  homepage FPR to 19.59%. In other words, path shape now helps the model tell
  homepages apart rather than hurting them.
- **The model is still not good enough to warn users on its own.** An FPR of 12.34%
  means about 1 in 8 legitimate pages would be flagged. The FPR on homepages (12.65%)
  and inner pages (12.27%) is about the same, so this is a general false-positive
  problem, not a homepage problem.
- **It now relies on host features and https.** `is_https` is the most important
  feature, and the host features (`host_length`, hyphens and digits in the host,
  subdomains) follow. These reflect differences between the two sources (94.62% of
  legitimate URLs use https against 69.13% of phishing URLs) and may not hold on real
  browsing. This is a remaining bias of the dataset.
- The rule-only baseline flags few legitimate pages (FPR 4.94%), but finds only
  17.82% of phishing URLs.

### Export to JSON

`ml/model/model.json` (the final all-features model; moved to `extension/model/model.json` in Phase 4), read back with a pure-Python
version of the tree-walking loop planned for `model.js`, and compared with
scikit-learn's `predict_proba` on the 2,210 test URLs:

| | Value |
|---|---|
| File size | 2,012,810 bytes |
| Trees / total nodes | 100 / 105,044 |
| Largest probability difference | 3.3 × 10⁻¹⁶ |
| Labels that differ at threshold 0.5 | 0 |

### Limitations

1. **False positives:** an FPR of 12.34% is too high for warnings on its own. Phase 5
   combines the model with page rules and sets thresholds; this number should guide
   that.
2. **Source differences the model can learn:** https use (94.62% vs. 69.13%) and host
   shape differ between Tranco/Common Crawl and OpenPhish. The model leans on them.
3. **The test set does not have the same bare-domain share for both classes**
   (19.51% of legitimate, 31.76% of phishing) because splitting by domain moves whole
   domains. The homepage and inner-page numbers are reported separately for this reason.
4. **Small groups:** 245 legitimate homepages and 303 bare-domain phishing URLs in the
   test set. One URL in the homepage group is 0.41 percentage points.
5. **URL only:** no page content, so phishing on a clean-looking URL is invisible to this model.
6. **One phishing source:** OpenPhish's community feed, Oct 2024 to Dec 2026. 31.77% of
   phishing URLs are on 5 shared hosting sites (`github.io`, `vercel.app`, `pages.dev`,
   `webflow.io`, `r2.dev`).
7. **Legitimate pages come from popular domains only** (Tranco top 100,000), from two
   weeks of one Common Crawl crawl. Small or new legitimate sites are not represented.
   Some Tranco domains are piracy or gambling sites; they were kept as "not phishing".
   Only 955 of 3,000 domains had a homepage captured with status 200.
8. **Different time periods:** phishing URLs span two years, legitimate pages two weeks.
9. **No dead-entry check** (docs/dataset.md).
10. **Short public-suffix list** (52 entries) for `num_subdomains` and site grouping.
11. **The normalizer was hardly exercised on real data:** few inputs needed changes.

## Phase 3, version 1 (superseded, measured 2026-12-22)

Kept for the record. Dataset version 1 had 5,129 URLs per class, almost no legitimate
homepages (7.7% bare-domain URLs against 57.2% for phishing), and a 5-URL host cap. It
used an 80/20 split by domain with 5-fold grouped CV on the training set. Test set:
1,676 URLs.

| Model | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|
| Rule-only baseline | 0.6438 | 0.4836 | 0.0995 | 0.1650 | 0.0582 |
| Random Forest, all 18 features | 0.8669 | 0.7786 | 0.8718 | 0.8226 | 0.1357 |
| Without `url_length`, `path_length` | 0.8669 | 0.7846 | 0.8600 | 0.8206 | 0.1293 |
| Only `url_length`, `path_length` | 0.7959 | 0.6689 | 0.8381 | 0.7440 | 0.2271 |
| Without all four length/path-shape features | 0.8371 | 0.7210 | 0.8803 | 0.7927 | 0.1865 |

The version 1 model labeled 62.11% (59/95) of real legitimate test homepages and
86.19% (337/391) of constructed homepages as phishing, against 8.91% (88/988) of
legitimate inner pages. That is why version 2 was built.
