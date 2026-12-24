"""Runs Semgrep with our own rules, offline (PRD A4).

Nothing is downloaded: the rules are local, metrics and the version check are off.
(`semgrep --validate` is not used: it contacts semgrep.dev.)
"""

import hashlib
import json
import os
import re
from pathlib import Path

from .findings import Finding, mask_secrets, secret_evidence, shorten, secret_values
from .rule_texts import RULES
from .run_tool import find_tool, run_tool
from .text_files import CANNOT_DECODE, convert_to_utf8

RULES_FOLDER = Path(__file__).resolve().parent.parent / "semgrep_rules"
TOTAL_SECONDS = 120
RULE_SECONDS = 10          # per rule and file
MAX_FILE_BYTES = 1_000_000
MAX_MEMORY_MB = 2_000
MAX_LISTED_FILES = 50
# On Windows, Semgrep makes a socket file in its temporary folder, and Windows limits the
# path of such a file. Measured with Semgrep 1.190.0: 79 works, 80 fails.
MAX_WINDOWS_TEMP_BYTES = 79


def command(semgrep, project):
    args = [semgrep, "scan", "--config", str(RULES_FOLDER), "--json", "--quiet", "--oss-only",
            "--metrics", "off", "--disable-version-check", "--no-rewrite-rule-ids",
            "--disable-nosem",      # a comment in the project cannot hide a finding
            "--no-git-ignore",      # files ignored by Git are in the ZIP, so check them too
            "--timeout", str(RULE_SECONDS), "--max-target-bytes", str(MAX_FILE_BYTES),
            "--max-memory", str(MAX_MEMORY_MB)]
    if os.name == "nt":
        args += ["-j", "1"]         # Semgrep has no parallel scanning on Windows
    return args + [str(project)]


def use_own_ignore_file(project):
    """Remove the project's ignore files, which could hide code, and Semgrep's default list,
    which skips tests and minified files. An empty file at the top does both."""
    for path in list(project.rglob("*")):
        if path.name.lower() == ".semgrepignore" and path.is_file():
            path.unlink()
    (project / ".semgrepignore").write_text("", encoding="utf-8")


def list_some(paths):
    shown = sorted(paths)[:MAX_LISTED_FILES]
    more = len(paths) - len(shown)
    return shown + ([f"{more} more not shown"] if more else [])


def rule_set():
    """Which rules were used. The fingerprint changes when any rule file changes."""
    text = "".join(f"{path.name}\n{path.read_text(encoding='utf-8')}\n"   # line ends do not matter
                   for path in sorted(RULES_FOLDER.glob("*.yaml"), key=lambda path: path.name))
    return {"name": "BrowseShield local rules", "rules": len(re.findall(r"^\s*- id:", text, re.M)),
            "fingerprint": hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]}


def check(status, message, details=(), version=None):
    return {"name": "Code (Semgrep)", "status": status, "message": message, "details": list(details),
            "tool": "Semgrep", "tool_version": version}


def scan_code(project, work):
    """Return (findings, check). `project` is the extracted copy; `work` is a separate folder."""
    semgrep = find_tool("semgrep")
    if not semgrep:
        return [], check("could_not_run", "Semgrep is not installed.")
    use_own_ignore_file(project)
    # Larger files are above Semgrep's limit in any encoding, and are reported below.
    undecoded = convert_to_utf8(path for path in project.rglob("*")
                                if path.is_file() and path.stat().st_size <= 2 * MAX_FILE_BYTES + 2)
    undecoded = {path.relative_to(project).as_posix() for path in undecoded}
    result = run_tool(command(semgrep, project), work, TOTAL_SECONDS,
                      extra_env={"SEMGREP_SETTINGS_FILE": str(work / "semgrep-settings.yml"),
                                 "SEMGREP_SEND_METRICS": "off"},
                      max_temp_bytes=MAX_WINDOWS_TEMP_BYTES if os.name == "nt" else None)
    if result.status == "long_temp":
        return [], check("could_not_run", "The path of the temporary folder is too long for Semgrep on Windows. Set "
                         "the TEMP and TMP variables to a short folder, such as C:\\Temp, and restart the service.")
    if result.status == "timeout":
        return [], check("could_not_run", f"The code scan was stopped after {TOTAL_SECONDS} seconds.")
    try:
        data = json.loads(result.output)
        results, errors, scanned = data["results"], data["errors"], data["paths"]["scanned"]
    except (ValueError, KeyError, TypeError):
        return [], check("could_not_run", f"The code scan did not finish (Semgrep exit code {result.code}).")
    version = data.get("version")
    # An error without a file is about the scan itself, such as a rule that did not load.
    if result.status != "ok" or result.code != 0 or any(not e.get("path") for e in errors):
        return [], check("could_not_run", f"The code scan did not finish (Semgrep exit code {result.code}).",
                         version=version)

    def relative(path):
        return Path(os.path.relpath(work / path, project)).as_posix()

    problems = {relative(error["path"]) for error in errors}
    done = {relative(path) for path in scanned}
    for path in project.rglob("*"):
        if path.is_file() and path.name != ".semgrepignore" and path.stat().st_size:
            name = path.relative_to(project).as_posix()
            if name not in done:
                problems.add(name)

    findings = build_findings(results, project, relative)
    problems |= undecoded
    if problems:
        names = [f"{name}: {CANNOT_DECODE}" if name in undecoded else name for name in problems]
        return findings, check("incomplete", f"{len(problems)} files were not fully checked (too large, too slow, or "
                               "not readable as text or code).", list_some(names), version)
    checked = len(done - {".semgrepignore"})
    if not checked:
        return findings, check("nothing_to_check", "The ZIP has no files that can be checked.", version=version)
    return findings, check("completed", f"{checked} files checked.", version=version)


def build_findings(results, project, relative):
    sources, matches, secrets = {}, [], set()
    for item in results:
        rule_id = item["check_id"].rsplit(".", 1)[-1]
        name = relative(item["path"])
        if name not in sources:
            sources[name] = (project / name).read_bytes()
        matched = sources[name][item["start"]["offset"]:item["end"]["offset"]].decode("utf-8", errors="replace")
        matches.append((rule_id, name, item, matched))
        if RULES[rule_id].category == "secrets":
            secrets |= secret_values(matched)
    # A secret found anywhere is hidden everywhere, also in the evidence of other rules.
    secrets = {value for value in secrets if len(value) >= 4}

    findings, masked = [], {}   # one masked text per line: a minified file has thousands of findings on one
    lines = {name: data.decode("utf-8", errors="replace").split("\n") for name, data in sources.items()}
    for rule_id, name, item, matched in matches:
        text = RULES[rule_id]
        line = item["start"]["line"]
        if text.category == "secrets":
            evidence = secret_evidence(matched)
        else:
            if (name, line) not in masked:
                masked[name, line] = mask_secrets(lines[name][line - 1], secrets)
            evidence = masked[name, line]
        findings.append(Finding(rule_id, text.name, text.category, text.severity, text.confidence, name, line,
                                shorten(evidence), text.impact, text.fix))
    return findings
