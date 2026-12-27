"""Checks Python packages with pip-audit (PRD A5). Online, so only with consent.

`pip-audit -r file` normally works like `pip install`, which can run code from packages.
We always use --no-deps --disable-pip, which only looks up names and versions. Those
options need exact versions, and pip-audit follows `-r <address>` lines without a clear
warning, so it gets a file we write ourselves: only "name==version" lines.
"""

import json
import re

from .findings import Finding, mask_token, shorten
from .rule_texts import RULES
from .run_tool import find_tool, run_tool, tool_version
from .text_files import CANNOT_DECODE, CannotDecode, read_text

SECONDS = 60
MAX_ROUNDS = 5
MAX_LISTED = 50
SEVERITY_NOTE = "severity not provided by pip-audit; check the advisory"
NO_VERSION = " has no exact version (==)"
HOW_TO_FIX = {
    "text": "In your project's folder, with its own virtual environment active, run this in PowerShell. "
            "It replaces requirements.txt. Then make a new ZIP.",
    "command": "pip freeze | Out-File -Encoding utf8 requirements.txt",
}
OTHER_FILES = ("pyproject.toml", "pipfile", "pipfile.lock", "poetry.lock", "uv.lock", "setup.py", "setup.cfg")

_PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([^\s;,]+)\s*(?:;.*)?$")
_VERSION = re.compile(r"v?(?:\d+!)?\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?(?:\+[a-z0-9.]+)?", re.I)
# A real address, "name @ address", or a local folder or package file.
_ADDRESS = re.compile(r"[a-z][a-z0-9+.-]*://|file:|[\w.-]+\s*(?:\[[^\]]*\])?\s*@\s*\S|\.{0,2}[\\/]|~[\\/]|[a-z]:[\\/]"
                      r"|\.{1,2}$|[\w.-]+(?:[\\/][\w.+-]+)+[\\/]?$|\S+\.(?:whl|zip|tar\.\w+|tgz)$", re.I)
_NAME_ONLY = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;].*)?$")


def check(status, message, details=(), version=None):
    return {"name": "Python packages (pip-audit)", "status": status, "message": message, "details": list(details),
            "tool": "pip-audit", "tool_version": version}


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def is_requirements_file(path):
    name = path.name.lower()
    return name.endswith(".txt") and (name.startswith("requirements") or path.parent.name.lower() == "requirements")


def read_requirements(text):
    """Return ([(line, name, version)], [(line, reason)]). Reasons never quote the line:
    addresses and options in it can hold passwords."""
    pins, skipped = [], []
    lines = iter(enumerate(text.splitlines(), 1))
    for number, line in lines:
        while line.endswith("\\") and not line.lstrip().startswith("#"):   # like pip: a comment ends here
            line = line[:-1] + " " + next(lines, (0, ""))[1]
        line = re.sub(r"(^|\s)#.*", "", line)
        line = re.sub(r"\s--hash[= ]\S+", "", line).strip()
        line = re.sub(r"\s+", " ", line)   # very long gaps would make the patterns below slow
        if not line:
            continue
        pin = _PIN.match(line)
        if pin and _VERSION.fullmatch(pin[2]):
            pins.append((number, pin[1], pin[2]))
        elif line.startswith("-"):
            if re.match(r"-(?:r|c|e)\b|--(?:requirement|constraint|editable)\b", line):
                skipped.append((number, "refers to another file, folder or address"))
        elif _ADDRESS.match(line):
            skipped.append((number, "is an address or a local path, not a package from PyPI"))
        elif name := _NAME_ONLY.match(line):
            skipped.append((number, mask_token(name[1]) + NO_VERSION))
        elif "\ufffd" in line:
            skipped.append((number, "has characters that cannot be decoded"))
        else:
            skipped.append((number, "is not in the form name==version"))
    return pins, skipped


def unpinned_line(file, names):
    """One line for all packages of a file without an exact version: how many, and which."""
    names = list({normalize(name): name for name in names}.values())
    more = len(names) - MAX_LISTED
    return (f"{file}: {len(names)} {'package has' if len(names) == 1 else 'packages have'} no exact version (==): "
            + ", ".join(names[:MAX_LISTED]) + (f", and {more} more" if more > 0 else ""))


def audit(tool, pins, work):
    """Look up {(name, version)}. Returns {(name, version): (ids, fixes)}, None for unknown
    packages, or an error text."""
    # pip-audit stops if one name has two versions, so each round holds a name once.
    rounds = []
    for name, version in sorted(pins):
        target = next((one for one in rounds if name not in one), None)
        if target is None:
            rounds.append(target := {})
        target[name] = version
    answers = {pin: None for pin in pins}
    if len(rounds) > MAX_ROUNDS:
        return "the files ask for too many different versions of one package"
    for index, one in enumerate(rounds):
        path = work / f"pins-{index}.txt"
        path.write_text("".join(f"{name}=={version}\n" for name, version in one.items()), encoding="utf-8")
        result = run_tool([tool, "-r", str(path), "--no-deps", "--disable-pip", "--format", "json",
                           "--vulnerability-service", "pypi", "--desc", "off", "--progress-spinner", "off",
                           "--cache-dir", str(work / "cache")], work, SECONDS, online=True)
        if result.status == "timeout":
            return "pip-audit took too long. PyPI may not be reachable"
        try:
            for item in json.loads(result.output)["dependencies"]:
                name = normalize(item["name"])
                if "vulns" in item and name in one:
                    vulns = item["vulns"]
                    answers[(name, one[name])] = (sorted({vuln["id"] for vuln in vulns}),
                                                  sorted({fix for vuln in vulns for fix in vuln["fix_versions"]}))
        except (ValueError, KeyError, TypeError):
            return "pip-audit gave no result. PyPI may not be reachable"
    return answers


def scan_pip(project, work):
    """Return (findings, check)."""
    unpinned = []   # one line per file, shown before the other details
    findings, result = scan_requirements(project, work, unpinned)
    if unpinned:
        result["how_to_fix"] = HOW_TO_FIX
    result["details"] = limit(unpinned + result["details"])
    return findings, result


def scan_requirements(project, work, unpinned):
    files = [path for path in sorted(project.rglob("*")) if path.is_file()]
    requirements = [path for path in files if is_requirements_file(path)]
    if not requirements:
        other = sorted({path.relative_to(project).as_posix() for path in files if path.name.lower() in OTHER_FILES})
        if other:
            return [], check("could_not_run", "Cannot audit: only requirements files with exact versions (==) are "
                             "supported.", [f"{name}: cannot audit" for name in other[:MAX_LISTED]])
        return [], check("nothing_to_check", "No requirements.txt found.")
    tool = find_tool("pip-audit")
    if not tool:
        return [], check("could_not_run", "Cannot audit: pip-audit is not installed.")

    found, details, unreadable = [], [], 0
    for path in requirements:
        name = path.relative_to(project).as_posix()
        try:
            pins, skipped = read_requirements(read_text(path))
        except CannotDecode:
            details.append(f"{name}: cannot audit, {CANNOT_DECODE}")
            unreadable += 1
            continue
        found += [(name, line, normalize(package), version) for line, package, version in pins]
        if no_version := [reason.removesuffix(NO_VERSION) for _, reason in skipped if reason.endswith(NO_VERSION)]:
            unpinned.append(unpinned_line(name, no_version))
        details += [f"{name} line {line}: cannot audit, {reason}" for line, reason in skipped
                    if not reason.endswith(NO_VERSION)]
    if unreadable == len(requirements):
        return [], check("could_not_run", "Cannot audit: no requirements file could be decoded.", details)
    if not found:
        return [], check("could_not_run", "Cannot audit: no package has an exact version (==).", details)

    version = tool_version(tool, work)
    answers = audit(tool, {(package, version) for _, _, package, version in found}, work)
    if isinstance(answers, str):
        return [], check("could_not_run", f"Cannot audit: {answers}.", details, version)

    rule_id = "pip-vulnerable-dependency"
    text = RULES[rule_id]
    findings = []
    for file, line, package, pinned in found:
        answer = answers[(package, pinned)]
        if answer is None:
            details.append(f"{file} line {line}: cannot audit, {package} {pinned} is not on PyPI")
        elif answer[0]:
            ids, fixes = answer
            evidence = f"{package} {pinned}: {', '.join(ids)}" + (f" (fixed in {', '.join(fixes)})" if fixes else "")
            findings.append(Finding(rule_id, text.name, text.category, text.severity, text.confidence, file, line,
                                    shorten(evidence), text.impact, text.fix, [SEVERITY_NOTE]))
    message = f"{len(answers)} packages looked up. Packages that these need, but that are not listed, are not checked."
    return findings, check("incomplete" if details or unpinned else "completed", message, details, version)


def limit(details):
    more = len(details) - MAX_LISTED
    return details[:MAX_LISTED] + ([f"{more} more not shown"] if more > 0 else [])
