"""BrowseShield Audit: a small service on the user's own computer (PRD 4.2).

It receives a project ZIP from our extension, checks and extracts it into a temporary
folder, runs the scanners on it, deletes the folder and returns the findings. It keeps
nothing after the request and never runs code from the project.

Network: the code scan is offline. Only npm audit and pip-audit go online, and only when
the request says that the user agreed (X-BrowseShield-Online: yes). They send package
names and versions, nothing else from the project.

How it defends against other websites calling it. A website open in the same browser can
try to send requests to 127.0.0.1, so before any of the upload is read:

1. Listening on 127.0.0.1 only: other computers cannot connect.
2. Host must be exactly 127.0.0.1:8765. This stops DNS rebinding, where a website points
   its own domain name at this computer.
3. Origin must be exactly our extension. The browser sets Origin and page JavaScript
   cannot change it, so other websites and other extensions are refused.
4. A random per-install token must be in the X-BrowseShield-Token header. A website does
   not know it.
5. The service never sends CORS headers. A website that adds the token header makes the
   browser ask for permission first, the answer is no, and the upload is never sent.

Not covered: a program already running under the same user account can read the token
file and send any Origin it likes.

Logs hold only fixed texts and result codes, never file names or file contents.

Start: python audit_service/main.py
"""

import logging
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from scanners import npm_audit, pip_audit_scan
from scanners.findings import finish
from scanners.npm_audit import scan_npm
from scanners.pip_audit_scan import scan_pip
from scanners.run_tool import TEMP_PREFIX, LeftoverError, delete_folder
from scanners.semgrep_scan import rule_set, scan_code
from zip_validator import Limits, ZipRejected, extract_zip

HOST = "127.0.0.1"
PORT = 8765
# The ID comes from the public "key" in extension/manifest.json.
EXTENSION_ORIGIN = "chrome-extension://ipmojdmegnfcjeockkbapkogkoefbjja"
TOKEN_FILE = Path.home() / ".browseshield" / "audit_token"
STALE_SECONDS = 60 * 60
LIMITS_TEXT = ("These checks cannot find every vulnerability. A result without findings is not a guarantee "
               "that the project has no security problems.")

log = logging.getLogger("browseshield.audit")


# --- Token --------------------------------------------------------------------

def load_token(path=TOKEN_FILE):
    """Read this install's token, creating it on the first run."""
    if path.exists():
        token = path.read_text(encoding="ascii", errors="replace").strip()
        if re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            return token
        path.unlink()   # damaged file: make a new token
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="ascii") as file:
        file.write(token)
    return token


# --- Temporary folders ----------------------------------------------------------

def delete_stale_folders(temp_root):
    """Remove folders left behind if the service was killed during an upload."""
    for folder in Path(temp_root).glob(TEMP_PREFIX + "*"):
        try:
            stale = time.time() - folder.lstat().st_mtime > STALE_SECONDS
        except OSError:
            continue
        if stale:
            shutil.rmtree(folder, ignore_errors=True)


# --- Access checks ----------------------------------------------------------------

def refuse(status, code, message):
    return JSONResponse({"status": "error", "code": code, "message": message}, status)


class AccessGuard:
    """Runs before the app and answers refused requests without reading their body."""

    def __init__(self, app, token, origin, host):
        self.app = app
        self.expected = {b"host": host.encode(), b"origin": origin.encode()}
        self.token = token.encode()

    def problem(self, headers):
        for name, expected in self.expected.items():
            if [value for key, value in headers if key == name] != [expected]:
                return refuse(403, "forbidden", "This service only answers the BrowseShield AI extension.")
        sent = [value for key, value in headers if key == b"x-browseshield-token"]
        if len(sent) != 1 or not secrets.compare_digest(sent[0], self.token):
            return refuse(401, "bad_token", "The token is missing or wrong.")
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            return   # no WebSockets; the server refuses the connection
        response = self.problem(scope["headers"])
        await (response or self.app)(scope, receive, send)


# --- App ----------------------------------------------------------------------------

async def save_upload(request, path, limits):
    """Write the request body to `path`, counting the real bytes."""
    size = 0
    with open(path, "wb") as file:
        async for chunk in request.stream():
            size += len(chunk)
            if size > limits.zip_bytes:
                raise ZipRejected("zip_too_large")
            file.write(chunk)
    return size


def scan(project, work, online):
    """Run all checks on the extracted project. Returns the part of the answer about them."""
    project, work = project.resolve(), work.resolve()
    findings, checks = [], []
    scanners = [scan_code] + ([scan_npm, scan_pip] if online else [])
    for scanner in scanners:
        found, check = scanner(project, work)
        findings += found
        checks.append(check)
    if not online:
        checks += [tool.check("not_requested", "Not checked, because the online check was not selected.")
                   for tool in (npm_audit, pip_audit_scan)]
    return {"scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "rule_set": rule_set(),
            "checks": checks, **finish(findings)}


def accepted(zip_bytes, result, report):
    return JSONResponse({
        "status": "accepted",
        "message": LIMITS_TEXT,
        "zip_bytes": zip_bytes,
        "entries_total": result.entries_total,
        "files_extracted": result.files_extracted,
        "bytes_extracted": result.bytes_extracted,
        "skipped_folders": result.skipped_folders,
        "skipped_files_total": result.skipped_files_total,
        "skipped_files": result.skipped_files,
        **report,
    })


def create_app(token, limits=Limits(), temp_root=None, origin=EXTENSION_ORIGIN, host=f"{HOST}:{PORT}"):
    temp_root = temp_root or tempfile.gettempdir()
    delete_stale_folders(temp_root)
    busy = threading.Lock()
    # The /docs pages are off: they load scripts from the internet.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    async def check_upload(request, folder):
        zip_path = folder / "upload.zip"
        project = folder / "project"
        project.mkdir()
        zip_bytes = await save_upload(request, zip_path, limits)
        result = await run_in_threadpool(extract_zip, zip_path, project, limits)
        work = folder / "work"
        work.mkdir()
        online = request.headers.get("x-browseshield-online") == "yes"
        report = await run_in_threadpool(scan, project, work, online)
        return accepted(zip_bytes, result, report)

    @app.post("/audit/upload")
    async def upload(request: Request):
        if not busy.acquire(blocking=False):
            return refuse(409, "busy", "Another upload is still being checked. Try again in a moment.")
        folder, leftover = None, False
        try:
            folder = Path(tempfile.mkdtemp(prefix=TEMP_PREFIX, dir=temp_root))
            response = await check_upload(request, folder)
            log.info("Upload checked")
        except ZipRejected as error:
            log.info("Upload rejected: %s", error.code)
            status = 413 if error.code == "zip_too_large" else 422
            response = JSONResponse({"status": "rejected", "code": error.code,
                                     "message": error.message, "entry": error.entry}, status)
        except ClientDisconnect:
            log.info("Upload cancelled")
            response = refuse(400, "cancelled", "The upload was cancelled.")
        except LeftoverError:
            leftover = True   # a scanner's own temporary folder
        except Exception as error:
            # Only the type: the text of an error can quote what was uploaded.
            log.error("Upload failed: %s", type(error).__name__)
            response = refuse(500, "internal_error", "The service could not check this ZIP.")
        finally:
            if folder is not None and not delete_folder(folder):
                leftover = True
            busy.release()
        if leftover:
            log.error("The temporary folder could not be deleted")
            return refuse(500, "cleanup_failed", "The temporary copy of your project could not be deleted. "
                          f"Delete folders starting with {TEMP_PREFIX} in your temporary folder.")
        return response

    return AccessGuard(app, token, origin, host)


def main():
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    token = load_token()
    print("BrowseShield Audit service")
    print(f"Token for the upload page: {token}")
    print("Keep this window open. Press Ctrl+C to stop.\n")
    uvicorn.run(create_app(token), host=HOST, port=PORT, access_log=False, log_level="warning",
                server_header=False)


if __name__ == "__main__":
    main()
