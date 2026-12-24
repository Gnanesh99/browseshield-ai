"""Runs a scanner as a separate program, with a time limit and a clean environment.

The tool gets only the variables listed here, so a project file cannot make it send the
user's secrets anywhere, and its home folder is an empty temporary one, so the user's own
npm and pip settings (which can hold login tokens) are not used. What a tool prints is
never logged: it can quote the project.
"""

import os
import shutil
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

MAX_OUTPUT_BYTES = 50 * 1024 * 1024

# Needed to start programs, mostly on Windows.
BASE_VARIABLES = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "LANG", "LC_ALL")
# Only for the online checks: the user's own proxy and certificates.
ONLINE_VARIABLES = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy",
                    "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS")


@dataclass
class ToolResult:
    status: str        # "ok" (it ran, look at `code`), "missing", "timeout" or "failed"
    code: int = 0
    output: str = ""


def find_tool(name):
    """Full path of a tool: first next to our Python (the .venv), then on PATH."""
    return (shutil.which(name, path=str(Path(sys.executable).parent)) or shutil.which(name))


def clean_environment(home, online=False):
    names = BASE_VARIABLES + (ONLINE_VARIABLES if online else ())
    env = {name: os.environ[name] for name in names if name in os.environ}
    # Semgrep starts helper programs that live next to our Python.
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
    for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TMPDIR", "TEMP", "TMP"):
        env[name] = str(home)
    env["PYTHONUTF8"] = "1"   # Windows: read and write UTF-8
    return env


def stop_tree(process):
    """Stop the tool and every program it started."""
    if os.name == "nt":
        taskkill = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "taskkill.exe"
        subprocess.run([str(taskkill), "/F", "/T", "/PID", str(process.pid)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.kill()
    process.wait()


def run_tool(command, work, timeout, online=False, extra_env=None):
    """Run `command` in the folder `work`. Never raises for a tool problem."""
    home = work / "home"
    home.mkdir(exist_ok=True)
    env = clean_environment(home, online) | (extra_env or {})
    own_group = {} if os.name == "nt" else {"start_new_session": True}
    with tempfile.TemporaryFile(dir=work) as output:
        try:
            process = subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                       stdout=output, stderr=subprocess.DEVNULL, **own_group)
        except FileNotFoundError:
            return ToolResult("missing")
        except OSError:
            return ToolResult("failed")
        try:
            code = process.wait(timeout)
        except subprocess.TimeoutExpired:
            stop_tree(process)
            return ToolResult("timeout")
        size = output.seek(0, os.SEEK_END)
        if size > MAX_OUTPUT_BYTES:
            return ToolResult("failed", code)
        output.seek(0)
        return ToolResult("ok", code, output.read().decode("utf-8", errors="replace"))
