"""Measures scan time, memory and cleanup of the Audit service (docs/results.md, Phase 9).

Run `python tests/measure_audit.py`. It starts the real service on a free port, with its own
temporary folder, and uploads made-up projects. No online checks. Memory is that of the service
and all programs it starts, read from /proc, so it is only measured on Linux.
"""

import io
import json
import multiprocessing
import os
import pathlib
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "audit_service"), str(ROOT / "tests")]
from sample_apps import APPS, app_files  # noqa: E402
from zip_validator import Limits  # noqa: E402

ORIGIN, TOKEN = "chrome-extension://measurement", "measurement"
MB = 1024 * 1024


def serve(port, temp):
    import uvicorn
    from main import create_app
    for name in ("TMPDIR", "TEMP", "TMP"):
        os.environ[name] = temp
    tempfile.tempdir = temp
    app = create_app(TOKEN, origin=ORIGIN, host=f"127.0.0.1:{port}")
    uvicorn.run(app, host="127.0.0.1", port=port, access_log=False, log_level="error")


def make_zip(files, method=zipfile.ZIP_DEFLATED):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", method) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return data.getvalue()


def made_up_code(number, size):
    """Ordinary JavaScript without a finding, different in every file and on every line."""
    lines, length, row = [], 0, 0
    while length < size:
        row += 1
        line = f"function f{number}_{row}(a, b) {{ return a * {number * 7919 % 9973} + b - {row * 104729 % 9999}; }}"
        lines.append(line)
        length += len(line) + 1
    return "\n".join(lines)[:size].rsplit("\n", 1)[0] + "\n"


def projects():
    limits = Limits()
    for app in APPS:
        yield f"sample app {app}", app_files(app)
    yield "100 files of 5 KB", {f"src/f{i}.js": made_up_code(i, 5_000) for i in range(100)}
    yield "1,000 files of 5 KB", {f"src/f{i}.js": made_up_code(i, 5_000) for i in range(1_000)}
    yield "2,000 files of 5 KB", {f"src/f{i}.js": made_up_code(i, 5_000) for i in range(2_000)}
    yield "at the file limit", {f"src/f{i}.js": made_up_code(i, 500) for i in range(limits.extracted_files)}
    # Files over 1 MB are not scanned, so the size limit is reached with files just below that.
    size = 950_000
    yield "at the size limit", {f"src/f{i}.js": made_up_code(i, size) for i in range(limits.extracted_bytes // size)}


def refused():
    """One step over each limit."""
    limits = Limits()
    yield "ZIP too large", b"x" * (limits.zip_bytes + 1)
    yield "too many entries", make_zip({f"a/{i}.md": "" for i in range(limits.zip_entries + 1)})
    yield "too many files", make_zip({f"a/{i}.js": "x" for i in range(limits.extracted_files + 1)})
    yield "too much data", make_zip({f"a/{i}.js": made_up_code(i, 1_000_000)
                                     for i in range(limits.extracted_bytes // 999_000 + 2)})
    yield "zip bomb", make_zip({"a.js": b" " * (20 * MB)})


def memory_mb(pid):
    """Memory of a process and everything it started. Shared memory is split between them (PSS)."""
    total, pids = 0, [pid]
    for process in pids:
        try:
            for thread in pathlib.Path(f"/proc/{process}/task").iterdir():
                pids += [int(child) for child in (thread / "children").read_text().split()]
            total += int(pathlib.Path(f"/proc/{process}/smaps_rollup").read_text().split("Pss:")[1].split()[0])
        except (OSError, IndexError):
            pass   # it ended while we looked
    return total / 1024


class Peak:
    def __init__(self, pid):
        self.pid, self.value, self.stop = pid, 0, threading.Event()
        self.thread = threading.Thread(target=self.watch)

    def watch(self):
        while not self.stop.wait(0.05):
            self.value = max(self.value, memory_mb(self.pid))

    def __enter__(self):
        if sys.platform == "linux":
            self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        if self.thread.is_alive():
            self.thread.join()


def upload(port, data):
    request = urllib.request.Request(f"http://127.0.0.1:{port}/audit/upload", data, {
        "Origin": ORIGIN, "X-BrowseShield-Token": TOKEN, "Content-Type": "application/zip"})
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=600) as answer:
            body = json.load(answer)
    except urllib.error.HTTPError as error:
        body = json.load(error)
    except (urllib.error.URLError, OSError):   # refused before the whole ZIP was sent
        body = {"status": "refused while sending"}
    return time.perf_counter() - start, body


def main():
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="bsm-") as temp:
        service = multiprocessing.get_context("spawn").Process(target=serve, args=(port, temp), daemon=True)
        service.start()
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        print(f"Python {sys.version.split()[0]}, {os.cpu_count()} processors, {sys.platform}")
        if sys.platform == "linux":
            print(f"Service without work: {memory_mb(service.pid):.0f} MB")
        only = sys.argv[1:]
        rows = [(name, make_zip(files), files) for name, files in projects() if not only or name in only]
        rows += [(name, data, None) for name, data in refused() if not only or name in only]
        for name, data, files in rows:
            with Peak(service.pid) as peak:
                seconds, body = upload(port, data)
            left = len(os.listdir(temp))
            memory = f"{peak.value:6.0f} MB" if peak.value else "        -"
            unpacked = f"{sum(len(text) for text in files.values()) / MB:6.2f} MB" if files else "        -"
            result = body.get("code") or body["status"]
            if "checks" in body:
                scan = body["checks"][0]
                result = f"code scan {scan['status']}, {len(body['findings'])} findings. {scan['message']}"
            print(f"{name:26} ZIP {len(data) / MB:6.2f} MB  unpacked {unpacked}  files {len(files or ()):5}  "
                  f"{seconds:6.1f} s  peak {memory}  left behind {left}  {result}", flush=True)
        service.terminate()
        service.join()


if __name__ == "__main__":
    main()
