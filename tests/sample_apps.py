"""Builds the sample apps in tests/samples and compares a scan with expected.json.

Fake secrets are put together here, in pieces, so none appears whole in the repository.
Run `python tests/sample_apps.py` to print the comparison used in docs/results.md.
Run `python tests/sample_apps.py --zip FOLDER` to save the apps as ZIP files for the Audit page.
"""

import base64
import json
import pathlib
import sys
import tempfile
import time
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "tests" / "samples"
APPS = ("express_react", "flask_django", "clean")
sys.path.insert(0, str(ROOT / "audit_service"))

FAKE = {
    "PASSWORD": "fake-" + "Passw0rd-" + "123",
    "AWS_KEY": "AKIA" + "FAKE" * 4,
    "STRIPE_KEY": "sk_" + "live_" + "FAKE0fake1" * 3,
    "GENERIC_KEY": "fake" + "9f8e7d6c5b4a" * 2,
    "PRIVATE_KEY": "-----BEGIN RSA " + "PRIVATE KEY-----\n" + "RkFLRQ" * 10 + "\n-----END RSA " + "PRIVATE KEY-----",
}
FAKE["SPLIT_A"], FAKE["SPLIT_B"] = FAKE["STRIPE_KEY"][:7], FAKE["STRIPE_KEY"][7:]
FAKE["ENCODED_PASSWORD"] = base64.b64encode(FAKE["PASSWORD"].encode()).decode()


def app_files(app):
    """{path: text} of a sample app, with the fake secrets filled in."""
    files = {}
    for path in sorted((SAMPLES / app).rglob("*")):
        if path.is_file() and path.name != "expected.json":
            text = path.read_text(encoding="utf-8")
            for name, value in FAKE.items():
                text = text.replace("{{" + name + "}}", value)
            files[path.relative_to(SAMPLES / app).as_posix().removesuffix(".sample")] = text
    return files


def write_app(app, folder):
    for name, text in app_files(app).items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def save_zips(folder):
    folder.mkdir(parents=True, exist_ok=True)
    for app in APPS:
        path = folder / f"{app}.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, text in app_files(app).items():
                archive.writestr(name, text)
        print("Saved", path)


def compare(app, findings):
    """Return (expected entries with "result" added, findings that match no entry)."""
    files = app_files(app)
    entries = json.loads((SAMPLES / app / "expected.json").read_text(encoding="utf-8"))
    remaining = [finding for finding in findings if finding["category"] != "dependencies"]
    for entry in entries:
        lines = files[entry["file"]].split("\n")
        entry["line"] = next(number for number, line in enumerate(lines, 1) if entry["contains"] in line)
        matches = [f for f in remaining
                   if (f["file"], f["line"], f["category"]) == (entry["file"], entry["line"], entry["category"])]
        entry["result"] = "found" if matches else "missed"
        entry["rules"] = [f["rule_id"] for f in matches]
        remaining = [f for f in remaining if f not in matches]
    return entries, remaining


def main():
    if "--zip" in sys.argv:
        return save_zips(pathlib.Path(sys.argv[sys.argv.index("--zip") + 1]))
    from scanners.findings import finish
    from scanners.semgrep_scan import scan_code
    for app in APPS:
        with tempfile.TemporaryDirectory() as folder:
            project, work = pathlib.Path(folder).resolve() / "project", pathlib.Path(folder).resolve() / "work"
            work.mkdir()
            write_app(app, project)
            start = time.perf_counter()
            findings, check = scan_code(project, work)
            seconds = time.perf_counter() - start
        report = finish(findings)
        entries, extra = compare(app, report["findings"])
        print(f"\n== {app}: {check['status']}, {check['message']} {seconds:.1f} s, {len(report['findings'])} findings")
        for detail in check["details"]:
            print("   not fully checked:", detail)
        for category in sorted({entry["category"] for entry in entries}):
            group = [entry for entry in entries if entry["category"] == category]
            found = sum(entry["result"] == "found" for entry in group)
            print(f"   {category:14} planted {len(group):2}  found {found:2}  missed {len(group) - found:2}")
        for entry in entries:
            if entry["result"] != entry["expect"]:
                print(f"   DIFFERENT: {entry['file']}:{entry['line']} {entry['category']} expected {entry['expect']}, "
                      f"was {entry['result']}")
        for finding in extra:
            print(f"   NOT PLANTED: {finding['rule_id']} {finding['file']}:{finding['line']} {finding['evidence']}")
        if "-v" in sys.argv:
            for finding in report["findings"]:
                print("  ", finding["severity"], finding["file"], finding["line"], finding["evidence"], finding["notes"])


if __name__ == "__main__":
    main()
