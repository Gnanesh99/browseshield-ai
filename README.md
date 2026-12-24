# browseshield-ai

BrowseShield AI is a Chrome extension with two modules, Protect and Audit. See `docs/PRD.md`.

## Audit service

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

Expected against found on the sample apps (the numbers in `docs/results.md`):

```powershell
.\.venv\Scripts\python.exe tests\sample_apps.py
```
