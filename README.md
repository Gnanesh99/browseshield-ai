# browseshield-ai

BrowseShield AI is a Chrome extension with two modules, Protect and Audit. See `docs/PRD.md`.

## Audit service on Windows

The Audit upload page needs a small service running on your computer. You need
[Python](https://www.python.org/downloads/windows/) 3.11 or newer. In this version the
service only checks and unpacks the ZIP. It does not scan code yet.

Run these in PowerShell.

**1. Go to the project folder** (change the path to where your copy is):

```powershell
cd C:\path\to\browseshield-ai
```

**2. Install the dependencies** (only once; this step needs internet):

```powershell
py -3 -m venv .venv
```

```powershell
.\.venv\Scripts\python.exe -m pip install -r audit_service\requirements.txt
```

**3. Start the service.** It prints a token. Keep the window open; Ctrl+C stops it.

```powershell
.\.venv\Scripts\python.exe audit_service\main.py
```

**4. Reload the extension** at `chrome://extensions`. Its ID must be
`ipmojdmegnfcjeockkbapkogkoefbjja`.

**5. Open the upload page** and paste the token:

```
chrome-extension://ipmojdmegnfcjeockkbapkogkoefbjja/report/upload.html
```

The token is kept in `%USERPROFILE%\.browseshield\audit_token`. To get a new one, delete
that file and start the service again.

**Run the tests:**

```powershell
.\.venv\Scripts\python.exe -m pytest tests
```
