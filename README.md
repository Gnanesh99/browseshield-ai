# browseshield-ai (V1)

BrowseShield AI is a Chrome extension with two parts:

- **Protect** checks the page you are on and says "No significant threat detected", "Suspicious" or "High
  Risk", with reasons. On a risky page with a password field it shows a warning. It makes no network calls.
- **Audit** scans a ZIP of your own web project (JavaScript, TypeScript, Python) and lists security
  problems with suggested fixes. It uses a small service on your own computer.

Neither part is a guarantee. Read [the limitations](docs/limitations.md).

| Page | What is in it |
|---|---|
| [docs/PRD.md](docs/PRD.md) | Requirements and phases |
| [docs/results.md](docs/results.md) | Everything that was measured |
| [docs/limitations.md](docs/limitations.md) | What it cannot do |
| [docs/demo.md](docs/demo.md) | What is built, and a demo script |
| [docs/features.md](docs/features.md), [docs/dataset.md](docs/dataset.md) | The address features, the rules and the training data |

## Get the project

With [Git](https://git-scm.com/):

```powershell
git clone https://github.com/Gnanesh99/browseshield-ai.git
```

Or on GitHub: **Code**, then **Download ZIP**, and unpack it.

## Install the extension (Protect)

1. Open `chrome://extensions` in Chrome and switch on **Developer mode**.
2. Click **Load unpacked** and choose the folder `extension` inside the project.
3. Reload pages that were already open. Click the BrowseShield AI icon to see the result for a page.

Protect works now. Audit also needs a small service, see the next section.

## BrowseShield Audit: how to use it

Audit checks a ZIP of your own project for common security problems. It is not a guarantee: finding
nothing does not mean the project is secure.

Protect (the page warnings) works from the extension alone. Audit also needs a small program (the
"service") on your computer, so your source code never leaves your computer.

These are the short steps for Windows. Every step in detail, and the way with WSL, is in
[Audit service: setup in detail](#audit-service-setup-in-detail).

### One-time setup (needs internet)

1. [Install the extension](#install-the-extension-protect).
2. Install [Python](https://www.python.org/downloads/windows/) 3.11 or newer. Install
   [Node.js](https://nodejs.org/) too if you want the npm check.
3. In the BrowseShield folder (`browseshield-ai`), in PowerShell:

   ```powershell
   py -3 -m venv .venv
   ```

   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r audit_service\requirements.txt
   ```

### Each time you use it

1. Start the service, in the same folder, and keep the window open (Ctrl+C stops it):

   ```powershell
   .\.venv\Scripts\python.exe audit_service\main.py
   ```

2. Copy the token it prints. You paste it once: after the first upload the extension remembers it.
3. Click the BrowseShield AI icon, then "Check your own project (Audit)".
4. Choose your project ZIP, tick the consent box, and click "Upload and check".
5. Read the report. You can download it as an HTML file.

The page shows "Service running" or "Service not running" at the top. "How to use Audit" shows these steps.

### Does it need the internet?

- **ZIP checks and code scan:** no, fully offline.
- **Dependency checks (npm, Python):** yes, and they only run if you tick "Optional: also check
  dependencies online". The names and versions of your packages, including private package names, are
  sent to `registry.npmjs.org` and `pypi.org`. Your code is not sent.

### Tips for better results

- Zip only your project. The folders `node_modules`, `.git`, `venv`, `.venv`, `__pycache__`, `dist`
  and `build` are skipped automatically, but they still count toward the 50 MB, so leave them out.
- Python: only packages with an exact version (`flask==2.3.3`) can be checked. The report names the
  others and shows how to fix it: run this in your own project's folder, with its own virtual
  environment active. It replaces `requirements.txt`:

  ```powershell
  pip freeze | Out-File -Encoding utf8 requirements.txt
  ```

- npm: include `package-lock.json`. Without it the npm packages cannot be checked.

### If something goes wrong

- **"Service not running" or "No answer from the service":** start it again (step 1). The page checks
  again when you come back to its tab.
- **"Wrong token":** copy the current token from the service window.
- **"Code (Semgrep): Could not run":** the report gives the reason, for example that the scan was
  stopped after 120 seconds or that the path of the temporary folder is too long
  ([fix](#a-windows-powershell)). Semgrep calls its Windows version a beta; if it keeps failing, use
  [WSL, section B](#b-wsl-ubuntu).
- **"ZIP too large" or "ZIP rejected":** the page gives the reason. The limits are 50 MB for the ZIP,
  200 MB unpacked and 5,000 unpacked files.

## Audit service: setup in detail

The Audit page needs a small service running on your computer. It unpacks your ZIP into
a temporary folder, checks it, deletes it, and returns the findings.

Two ways to run it on a Windows PC. **Try A first.** Semgrep calls its native Windows
version a beta, so use B if the code scan says "could not run".

### A. Windows (PowerShell)

You need [Python](https://www.python.org/downloads/windows/) 3.11 or newer, and
[Node.js](https://nodejs.org/) (LTS) for the npm check. Without Node.js the rest still works.

**1. Go to the project folder** (change the path to where your copy is):

```powershell
cd C:\path\to\browseshield-ai
```

**2. Create the Python environment** (only once):

```powershell
py -3 -m venv .venv
```

**3. Install the dependencies** (once, and again when `requirements.txt` changes; needs
internet):

```powershell
.\.venv\Scripts\python.exe -m pip install -r audit_service\requirements.txt
```

**4. Check the scanners.** Each command should print a version:

```powershell
.\.venv\Scripts\semgrep.exe --disable-version-check --version
```

```powershell
.\.venv\Scripts\pip-audit.exe --version
```

```powershell
npm.cmd --version
```

**5. Start the service.** It prints a token. Keep the window open; Ctrl+C stops it.

```powershell
.\.venv\Scripts\python.exe audit_service\main.py
```

Then go to "Open the page" below.

If the page says that the path of the temporary folder is too long, use a shorter one in the
same PowerShell window, then start the service again there:

```powershell
New-Item -ItemType Directory -Force C:\Temp
```

```powershell
$env:TEMP = "C:\Temp"; $env:TMP = "C:\Temp"
```

### B. WSL (Ubuntu)

Stop the Windows service first: both use port 8765.

**1. Install WSL** (only once; in PowerShell as administrator, then restart the PC and
open "Ubuntu" from the Start menu):

```powershell
wsl --install -d Ubuntu
```

The next steps are typed in the Ubuntu window.

**2. Install the tools** (only once):

```bash
sudo apt update && sudo apt install -y git python3-venv nodejs npm
```

**3. Check the versions.** Python must be 3.11 or newer:

```bash
python3 --version
```

This must print a path that does **not** start with `/mnt/c`, or it is the Windows npm:

```bash
which npm
```

**4. Get your own copy inside Ubuntu** (faster than using the Windows folder):

```bash
git clone https://github.com/Gnanesh99/browseshield-ai.git ~/browseshield-ai
```

```bash
cd ~/browseshield-ai
```

**5. Create the environment and install** (only once):

```bash
python3 -m venv .venv
```

```bash
.venv/bin/python -m pip install -r audit_service/requirements.txt
```

**6. Start the service:**

```bash
.venv/bin/python audit_service/main.py
```

Chrome on Windows normally reaches it at the same address, `127.0.0.1:8765`. The token
is different from the Windows one, so paste it again.

### Open the page

1. Reload the extension at `chrome://extensions`. Its ID must be
   `ipmojdmegnfcjeockkbapkogkoefbjja`.
2. Click the BrowseShield AI icon and then "Check your own project (Audit)", or open this
   address. Paste the token:

```
chrome-extension://ipmojdmegnfcjeockkbapkogkoefbjja/report/upload.html
```

The report stays in that tab only. Use "Download report (HTML)" to keep it.

The token is kept in the file `.browseshield/audit_token` in your user folder. To get a
new one, delete that file and start the service again.

### Tests

On Windows:

```powershell
.\.venv\Scripts\python.exe -m pytest tests
```

On WSL or Linux:

```bash
.venv/bin/python -m pytest tests
```

Extension tests, on any system (needs Node.js and Chrome; Chrome runs without a window and
with its own empty profile):

```powershell
node --test
```

If Chrome is not found, set `BROWSESHIELD_CHROME` to the full path of `chrome.exe`.

### Measurements

These print the numbers used in `docs/results.md`. Close other programs first.

Planted against found problems on the sample apps:

```powershell
.\.venv\Scripts\python.exe tests\sample_apps.py
```

Scan times, the time of each step, and memory. Takes about 3 minutes on Linux and 15 on Windows:

```powershell
.\.venv\Scripts\python.exe tests\measure_audit.py
```

What Protect adds to a page. Shows its progress. Took 79 seconds on Linux, and stops by itself after 10 minutes at most:

```powershell
node tests\measure_protect.js
```
