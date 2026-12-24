"""Checks npm packages with `npm audit` (PRD A5). Online, so only with consent.

npm never sees the project folder. A project's .npmrc can send the audit to another
server and make npm attach environment variables as a login token (we tested this). So
npm runs in an empty folder with two files we write ourselves, holding only package names
and versions. With --package-lock-only and --ignore-scripts nothing is installed or run.
"""

import json
import os
import re
from pathlib import Path, PurePosixPath

from .findings import Finding, shorten
from .rule_texts import RULES
from .run_tool import find_tool, run_tool
from .text_files import CANNOT_DECODE, CannotDecode, read_text

REGISTRY = "https://registry.npmjs.org/"
SECONDS = 60
MAX_LOCKFILES = 5
LOCKFILES = ("npm-shrinkwrap.json", "package-lock.json")   # npm prefers the first
SEVERITY = {"critical": "Critical", "high": "High", "moderate": "Medium", "low": "Low", "info": "Low"}
_NAME = re.compile(r"(?:@[a-z0-9~._-]+/)?[a-z0-9~_.-]+", re.I)
_VERSION = re.compile(r"\d+\.\d+\.\d+[0-9A-Za-z.+-]*")


def check(status, message, details=()):
    return {"name": "npm packages (npm audit)", "status": status, "message": message, "details": list(details)}


def npm_command():
    npm = find_tool("npm")
    if not npm:
        return None
    if os.name == "nt":   # npm.cmd is a script for cmd.exe; start Node.js directly instead
        node, cli = find_tool("node"), Path(npm).parent / "node_modules" / "npm" / "bin" / "npm-cli.js"
        return [node, str(cli)] if node and cli.exists() else None
    return [npm]


def read_json(path):
    data = json.loads(read_text(path))
    if not isinstance(data, dict):
        raise ValueError
    return data


def installed_packages(lock):
    """All entries of a lockfile as {path: entry}. Version 1 files are a tree; flatten it."""
    if isinstance(lock.get("packages"), dict):
        return {path: entry for path, entry in lock["packages"].items() if path and isinstance(entry, dict)}
    packages = {}

    def walk(entries, prefix):
        for name, entry in entries.items():
            path = f"{prefix}node_modules/{name}"
            packages[path] = {"version": entry.get("version"), "resolved": entry.get("resolved"),
                              "dependencies": entry.get("requires") or {}, "dev": entry.get("dev", False)}
            walk(entry.get("dependencies") or {}, path + "/")

    walk(lock.get("dependencies") or {}, "")
    return packages


def clean_lock(packages):
    """Keep only names, versions and links between packages. Returns (entries, skipped names)."""
    kept, skipped = {}, []
    for path, entry in packages.items():
        name = path.rsplit("node_modules/", 1)[-1]
        if "node_modules/" not in path or entry.get("link"):
            continue   # the project's own workspaces
        name = entry.get("name") or name
        resolved = str(entry.get("resolved") or "https:")
        if not (_NAME.fullmatch(str(name)) and _VERSION.fullmatch(str(entry.get("version")))
                and resolved.startswith(("https:", "http:")) and ".." not in path.split("/")):
            skipped.append(path)   # from Git, a file or a link: not the package on npm
            continue
        kept[path] = {"name": str(name), "version": entry["version"]}
        if isinstance(entry.get("dependencies"), dict):
            kept[path]["dependencies"] = {str(k): str(v) for k, v in entry["dependencies"].items()}
    return kept, skipped


def audit_lockfile(npm, packages, work):
    """Run npm audit on cleaned copies. Returns the parsed answer or an error text."""
    folder = work / "npm"
    folder.mkdir()
    root = {"name": "project", "version": "1.0.0"}
    (folder / "package.json").write_text(json.dumps(root), encoding="utf-8")
    lock = {**root, "lockfileVersion": 3, "requires": True, "packages": {"": root, **packages}}
    (folder / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    (folder / "empty-npmrc").write_text("", encoding="utf-8")
    (folder / "empty-global-npmrc").write_text("", encoding="utf-8")
    result = run_tool([*npm, "audit", "--package-lock-only", "--ignore-scripts", "--json",
                       f"--registry={REGISTRY}", f"--userconfig={folder / 'empty-npmrc'}",
                       f"--globalconfig={folder / 'empty-global-npmrc'}", f"--cache={folder / 'cache'}",
                       "--no-update-notifier", "--loglevel=silent"], folder, SECONDS, online=True)
    if result.status == "timeout":
        return "npm audit took too long. The npm registry may not be reachable."
    try:
        answer = json.loads(result.output)
        if result.status == "ok" and isinstance(answer["vulnerabilities"], dict):
            return answer
    except (ValueError, KeyError, TypeError):
        pass
    return "npm audit gave no result. The npm registry may not be reachable."


def line_of(text, *needles):
    for needle in needles:
        for number, line in enumerate(text.splitlines(), 1):
            if needle in line:
                return number
    return None


def build_findings(answer, packages, package_json, lock_path, project):
    rule_id = "npm-vulnerable-dependency"
    text = RULES[rule_id]
    direct = read_text(package_json)
    locked = read_text(lock_path)
    findings = []
    for name, item in answer["vulnerabilities"].items():
        advisories = [via for via in item.get("via", []) if isinstance(via, dict)]
        if not advisories:
            continue   # listed only because it uses a vulnerable package, which has its own finding
        ids = sorted({str(via.get("url", "")).rsplit("/", 1)[-1] for via in advisories} - {""})
        severities = [via.get("severity") for via in advisories]
        severity = next((SEVERITY[s] for s in SEVERITY if s in severities), "Medium")
        versions = sorted({packages[node]["version"] for node in item.get("nodes", []) if node in packages})
        file, line = package_json, line_of(direct, f'"{name}":')
        if line is None:
            file, line = lock_path, line_of(locked, f'node_modules/{name}"', f'"{name}":') or 1
        for version in versions:
            notes = ["severity from npm"]
            if len(versions) > 1:
                notes.append("several versions of this package are used; some advisories may not apply to this one")
            findings.append(Finding(
                rule_id, text.name, text.category, severity, text.confidence, file.relative_to(project).as_posix(),
                line, shorten(f"{name} {version}: {', '.join(ids)}"), text.impact, text.fix, notes))
    return findings


def scan_npm(project, work):
    """Return (findings, check)."""
    manifests = sorted(project.rglob("package.json"), key=lambda path: (len(path.parts), path))
    if not manifests:
        return [], check("nothing_to_check", "No package.json found.")
    npm = npm_command()
    if not npm:
        return [], check("could_not_run", "Cannot audit: npm is not installed. Install Node.js to check npm packages.")

    findings, details, audited, covered = [], [], 0, set()
    for package_json in manifests:
        folder = package_json.parent
        name = package_json.relative_to(project).as_posix()
        lock_path = next((folder / lock for lock in LOCKFILES if (folder / lock).is_file()), None)
        if folder in covered and lock_path is None:
            continue   # a workspace, listed in a lockfile further up
        if lock_path is None:
            other = next((lock for lock in ("yarn.lock", "pnpm-lock.yaml", "bun.lock") if (folder / lock).is_file()),
                         None)
            details.append(f"{name}: cannot audit, " + (f"{other} is not supported by npm audit" if other else
                                                         "there is no package-lock.json"))
            continue
        if audited == MAX_LOCKFILES:
            details.append(f"{name}: cannot audit, only {MAX_LOCKFILES} lockfiles are checked per project")
            continue
        reading = lock_path
        try:
            packages, skipped = clean_lock(everything := installed_packages(read_json(lock_path)))
            reading = package_json
            read_json(package_json)
        except CannotDecode:
            details.append(f"{reading.relative_to(project).as_posix()}: cannot audit, {CANNOT_DECODE}")
            continue
        except (ValueError, AttributeError, TypeError, RecursionError):
            details.append(f"{reading.relative_to(project).as_posix()}: cannot audit, it is not valid JSON of the "
                           "expected form")
            continue
        covered |= {folder.joinpath(*PurePosixPath(path).parts) for path in everything if "node_modules" not in path}
        audited += 1
        if skipped:
            details.append(f"{name}: {len(skipped)} packages not audited, they do not come from the npm registry")
        if not packages:
            continue
        run_folder = work / f"npm-{audited}"
        run_folder.mkdir()
        answer = audit_lockfile(npm, packages, run_folder)
        if isinstance(answer, str):
            details.append(f"{name}: cannot audit, {answer}")
            audited -= 1
            continue
        findings += build_findings(answer, packages, package_json, lock_path, project)

    if not audited:
        return findings, check("could_not_run", "Cannot audit the npm packages.", details)
    if details:
        return findings, check("incomplete", "Some npm packages could not be audited.", details)
    return findings, check("completed", f"{audited} lockfiles checked.")
