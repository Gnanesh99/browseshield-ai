# BrowseShield AI: limitations

What the project cannot do, in one place. Numbers and details are in `docs/results.md`.
"No significant threat detected" and an empty report are never a guarantee.

## Protect

1. **It makes mistakes in both directions.** On the held-out test set, from the address alone, it flagged 43% of the
   phishing addresses and missed 57%. It also flagged 2.2% of the legitimate ones. Rules that look at the page can
   find more, but how much more was not measured on a large data set.
2. **A page can avoid the rules.** For example, it can draw its own password field instead of using a real
   one, show the brand only in a picture, or build the login form in a frame of another site.
3. **A page's script can remove or cover the banner.** An extension cannot prevent that. The popup is
   outside the page and still shows the level.
4. **The banner only appears on pages with a password field.** Other pages show their level only in
   the popup. Frames inside a page are not checked.
5. **Only 30 brands are known, and the brand check makes mistakes:** it caused 13 of the 27 false alarms on the test
   set. Copies of other companies are only found by the address model.
6. **The model only sees the address.** Phishing on a normal-looking address or on a hacked real site
   can look harmless to it.
7. **The training data is narrow:** one phishing source (OpenPhish), and legitimate pages only from popular sites.
   It will get older; there is no automatic update.
8. **The page rules could not be measured on a large data set,** because the data has addresses and
   not pages. They were tried on 40 captured pages.
9. **It is not a replacement** for the browser's own phishing protection, a password manager or care.

## Audit

1. **Static analysis cannot find every vulnerability.** It misses, for example, wrong business logic, missing
   permission checks, problems that need several files to see, and anything in the hosting.
2. **On our own sample apps 37 of 45 planted problems were found, and there was 1 false alarm.** We wrote both the
   apps and the rules, so real projects can be worse.
3. **Only JavaScript, TypeScript and Python are understood.** `node_modules`, `venv`, `dist`, `build` and similar
   folders are skipped, and so are unknown file types.
4. **Big projects may not be scanned.** The code scan stops after 120 seconds, and files over 1 MB are
   not checked. The report says so. What counts is the amount of code and, on Windows, also the number of files. On native Windows 9.49 MB of made-up code
   was stopped in one run and finished in another; on Linux it took 53 seconds.
   Real projects are usually small, because `node_modules`, `venv`, `.venv` and `.git` are skipped.
5. **Native Windows is slow.** 100 small files took 13 to 29 seconds in total (Linux: 5), and 5,000 took about 4 minutes.
   The 120 seconds only cover Semgrep. Before that, every file is opened once to check its text encoding, which
   took 105 seconds for 2,000 files and 117 seconds for 5,000. Semgrep used about 900 MB of memory. The page shows no progress meanwhile.
6. **Dependencies:** only packages in `package-lock.json` or `npm-shrinkwrap.json`, and exact `==` versions in
   requirements files. Only known, published advisories are found.
7. **The online check sends package names and versions** to npmjs.org and pypi.org, also private names.
   It only runs when you tick the box.
8. **Masking uses patterns.** A secret in an unusual form can still be visible in a code line of the
   report. Look through a report before you share it.
9. **Text encodings:** UTF-8 and UTF-16 with a byte order mark are read. Other files are named in the report as not checked.

## The local service

1. **Other programs of the same user are not kept out.** They can read the token file. On a shared computer, a
   program that takes port 8765 first could receive your ZIP. Start the service yourself and stop it after use.
2. **A forced stop or a power cut can leave the temporary copy behind.** It is deleted at the next start
   if it is older than an hour. Deleting is a normal file delete; the disk is not overwritten.
3. **Semgrep calls its Windows version a beta.** The README has a second way with WSL.

## Not tested

- Windows: npm audit with a real project, and the WSL steps.
- Browsers other than Chrome and Chromium.
- People: nobody has checked if users understand the warning or follow it.
