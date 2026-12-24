"""Measures scan time, memory and cleanup of the Audit service (docs/results.md, Phase 9).

Run `python tests/measure_audit.py`. It starts the real service on a free port, with its own
temporary folder, and uploads made-up projects. Memory is the highest total of the service and all
programs it starts that is really in RAM. Memory that they share is counted once on Linux (PSS) but
several times on Windows (working set), so the Windows number is a bit too high. It is not
measured on other systems.

Add names to run only some projects, for example: python tests/measure_audit.py "2,000 files of 5 KB"
Add --online to run the npm and Python checks too. They send the made-up package names.
"""

import ctypes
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
from contextlib import contextmanager

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "audit_service"), str(ROOT / "tests")]
from sample_apps import APPS, app_files  # noqa: E402
from zip_validator import Limits  # noqa: E402

ORIGIN, TOKEN = "chrome-extension://measurement", "measurement"
MB = 1024 * 1024


# The steps of one upload, in the order in which they are printed.
STEPS = ("receive the ZIP", "check the ZIP", "unpack", "read and convert files", "Semgrep", "stop Semgrep",
         "read Semgrep's answer", "npm check", "Python check", "delete")


class Steps:
    """Measures the steps by wrapping functions of the service, which stay unchanged."""

    def __init__(self):
        self.seconds, self.inner = dict.fromkeys(STEPS, 0.0), [0.0]

    @contextmanager
    def time(self, step):
        start = time.perf_counter()
        self.inner.append(0.0)
        try:
            yield
        finally:
            total = time.perf_counter() - start
            self.seconds[step] += total - self.inner.pop()   # without the steps inside this one
            self.inner[-1] += total

    def wrap(self, module, name, step):
        function = getattr(module, name)

        def timed(*args, **kwargs):
            with self.time(step):
                return function(*args, **kwargs)
        setattr(module, name, timed)

    def install(self, send):
        import main
        import zip_validator
        from scanners import run_tool, semgrep_scan
        self.wrap(main, "extract_zip", "check the ZIP")
        self.wrap(zip_validator, "_extract_file", "unpack")
        self.wrap(main, "scan_code", "read Semgrep's answer")
        self.wrap(semgrep_scan, "use_own_ignore_file", "read and convert files")
        self.wrap(semgrep_scan, "convert_to_utf8", "read and convert files")
        self.wrap(semgrep_scan, "run_tool", "Semgrep")
        self.wrap(main, "scan_npm", "npm check")
        self.wrap(main, "scan_pip", "Python check")
        self.wrap(run_tool, "stop_tree", "stop Semgrep")   # after the time limit
        self.wrap(run_tool, "delete_folder", "delete")   # the tools' own temporary folder
        receive, delete = main.save_upload, main.delete_folder

        async def timed_receive(*args):
            self.seconds.update(dict.fromkeys(STEPS, 0.0))
            with self.time("receive the ZIP"):
                return await receive(*args)

        def last_delete(folder):
            with self.time("delete"):
                done = delete(folder)
            send.send(dict(self.seconds))
            return done
        main.save_upload, main.delete_folder = timed_receive, last_delete


def serve(port, temp, send):
    import uvicorn
    from main import create_app
    for name in ("TMPDIR", "TEMP", "TMP"):
        os.environ[name] = temp
    tempfile.tempdir = temp
    Steps().install(send)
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


class ProcessEntry(ctypes.Structure):   # PROCESSENTRY32W of the Windows API
    _fields_ = [("size", ctypes.c_uint32), ("usage", ctypes.c_uint32), ("pid", ctypes.c_uint32),
                ("heap", ctypes.c_size_t), ("module", ctypes.c_uint32), ("threads", ctypes.c_uint32),
                ("parent", ctypes.c_uint32), ("priority", ctypes.c_long), ("flags", ctypes.c_uint32),
                ("name", ctypes.c_wchar * 260)]


class MemoryCounters(ctypes.Structure):   # PROCESS_MEMORY_COUNTERS of the Windows API
    _fields_ = [("size", ctypes.c_uint32), ("faults", ctypes.c_uint32), *[(name, ctypes.c_size_t) for name in (
        "peak_working_set", "working_set", "peak_paged_pool", "paged_pool", "peak_other_pool", "other_pool",
        "pagefile", "peak_pagefile")]]


def windows_memory_mb(pid):
    """Memory in RAM (working set) of a process and everything it started."""
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.CreateToolhelp32Snapshot.restype = api.OpenProcess.restype = ctypes.c_void_p
    for function in (api.Process32FirstW, api.Process32NextW):
        function.argtypes = [ctypes.c_void_p, ctypes.POINTER(ProcessEntry)]
    api.K32GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(MemoryCounters), ctypes.c_uint32]
    api.CloseHandle.argtypes = [ctypes.c_void_p]

    children, entry = {}, ProcessEntry(size=ctypes.sizeof(ProcessEntry))
    snapshot = api.CreateToolhelp32Snapshot(2, 0)   # 2: the list of processes
    more = api.Process32FirstW(snapshot, entry)
    while more:
        children.setdefault(entry.parent, []).append(entry.pid)
        more = api.Process32NextW(snapshot, entry)
    api.CloseHandle(snapshot)

    total, pids = 0, [pid]
    for process in pids:
        pids += [child for child in children.get(process, ()) if child not in pids]
        handle = api.OpenProcess(0x1000, False, process)   # 0x1000: only limited information
        if handle:
            counters = MemoryCounters(size=ctypes.sizeof(MemoryCounters))
            if api.K32GetProcessMemoryInfo(handle, counters, counters.size):
                total += counters.working_set
            api.CloseHandle(handle)
    return total / MB


def memory_mb(pid):
    """Memory of a process and everything it started. Shared memory is split between them (PSS)."""
    if sys.platform == "win32":
        return windows_memory_mb(pid)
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
        while not self.stop.wait(0.1):
            self.value = max(self.value, memory_mb(self.pid))

    def __enter__(self):
        if sys.platform in ("linux", "win32"):
            self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        if self.thread.is_alive():
            self.thread.join()


def upload(port, data, online):
    request = urllib.request.Request(f"http://127.0.0.1:{port}/audit/upload", data, {
        "Origin": ORIGIN, "X-BrowseShield-Token": TOKEN, "Content-Type": "application/zip",
        **({"X-BrowseShield-Online": "yes"} if online else {})})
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
        spawn = multiprocessing.get_context("spawn")
        timings, send = spawn.Pipe(duplex=False)
        service = spawn.Process(target=serve, args=(port, temp, send), daemon=True)
        service.start()
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        print(f"Python {sys.version.split()[0]}, {os.cpu_count()} processors, {sys.platform}")
        if sys.platform in ("linux", "win32"):
            print(f"Service without work: {memory_mb(service.pid):.0f} MB")
        online = "--online" in sys.argv
        only = [name for name in sys.argv[1:] if name != "--online"]
        rows = [(name, make_zip(files), files) for name, files in projects() if not only or name in only]
        rows += [(name, data, None) for name, data in refused() if not only or name in only]
        for name, data, files in rows:
            with Peak(service.pid) as peak:
                seconds, body = upload(port, data, online)
            left = len(os.listdir(temp))
            memory = f"{peak.value:6.0f} MB" if peak.value else "        -"
            unpacked = f"{sum(len(text) for text in files.values()) / MB:6.2f} MB" if files else "        -"
            result = body.get("code") or body["status"]
            if "checks" in body:
                scan = body["checks"][0]
                result = f"code scan {scan['status']}, {len(body['findings'])} findings. {scan['message']}"
            print(f"{name:26} ZIP {len(data) / MB:6.2f} MB  unpacked {unpacked}  files {len(files or ()):5}  "
                  f"{seconds:6.1f} s  peak {memory}  left behind {left}  {result}", flush=True)
            if timings.poll(1):
                steps = timings.recv()
                steps["other"] = seconds - sum(steps.values())
                if seconds >= 1:
                    print("    " + ", ".join(f"{step} {value:.1f} s" for step, value in steps.items()), flush=True)
        service.terminate()
        service.join()


if __name__ == "__main__":
    main()
