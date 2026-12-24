"""Tests for audit_service/zip_validator.py (PRD A2, A3). Run: python -m pytest tests/"""

import io
import pathlib
import random
import stat
import struct
import sys
import zipfile

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit_service"))

import zip_validator  # noqa: E402
from zip_validator import Limits, ZipRejected, extract_zip  # noqa: E402

MB = 1024 * 1024


def make_zip(entries, method=zipfile.ZIP_DEFLATED):
    """Build a ZIP in memory. Each entry is (name or ZipInfo, data)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as archive:
        for name, data in entries:
            if isinstance(name, str):
                info = zipfile.ZipInfo("x")
                info.filename = name   # set later, so Python does not clean the name
                info.compress_type = method
                name = info
            archive.writestr(name, data)
    return buffer.getvalue()


def special(name, kind, data="target"):
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = (kind | 0o777) << 16
    return info, data


def patch_headers(data, offset_local, offset_central, fmt, value):
    """Overwrite one field in every local and central header."""
    data = bytearray(data)
    for signature, offset in ((b"PK\x03\x04", offset_local), (b"PK\x01\x02", offset_central)):
        start = data.find(signature)
        while start >= 0:
            struct.pack_into(fmt, data, start + offset, value)
            start = data.find(signature, start + 4)
    return bytes(data)


@pytest.fixture
def run(tmp_path):
    def _run(data, **limits):
        (tmp_path / "upload.zip").write_bytes(data)
        target = tmp_path / "project"
        target.mkdir()
        return extract_zip(tmp_path / "upload.zip", target, Limits(**limits))
    _run.target = tmp_path / "project"
    _run.outside = tmp_path
    return _run


def assert_rejected(run, code, data, **limits):
    with pytest.raises(ZipRejected) as error:
        run(data, **limits)
    assert error.value.code == code
    # Nothing was written next to the project folder.
    assert sorted(p.name for p in run.outside.iterdir()) == ["project", "upload.zip"]


def extracted(run):
    return sorted(p.relative_to(run.target).as_posix() for p in run.target.rglob("*") if p.is_file())


# --- Accepted ZIPs ------------------------------------------------------------

def test_default_limits():
    assert Limits() == Limits(zip_bytes=50 * MB, extracted_bytes=200 * MB, extracted_files=5_000,
                              zip_entries=50_000, ratio=100)


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_normal_zip(run, method):
    result = run(make_zip([("app/", ""), ("app/main.py", "print(1)\n"), ("./app/pages/[id].tsx", "x"),
                           ("app/.env", "A=1"), ("Dockerfile", "FROM x"), ("empty.txt", "")], method))
    assert extracted(run) == ["Dockerfile", "app/.env", "app/main.py", "app/pages/[id].tsx", "empty.txt"]
    assert (run.target / "app/main.py").read_text() == "print(1)\n"
    assert (result.files_extracted, result.entries_total) == (5, 6)
    assert result.bytes_extracted == 9 + 1 + 3 + 6


def test_other_file_types_are_skipped_and_listed(run):
    result = run(make_zip([("a.js", "1"), ("logo.png", "p"), ("run.exe", "MZ"), ("inner.zip", "PK"),
                           ("CON.png", "never written")]))
    assert extracted(run) == ["a.js"]
    assert result.skipped_files == ["logo.png", "run.exe", "inner.zip", "CON.png"]
    assert result.skipped_files_total == 4


def test_skipped_list_is_capped_but_counted(run):
    result = run(make_zip([("a.js", "1")] + [(f"{i}.png", "") for i in range(250)]))
    assert (len(result.skipped_files), result.skipped_files_total) == (200, 250)


def test_skipped_folders_are_not_extracted_or_counted(run):
    folders = ["node_modules", ".git", "venv", ".venv", "__pycache__", "dist", "build"]
    entries = [("a.js", "1"), ("web/Node_Modules/x/index.js", "1"), ("src/build.js", "1")]
    entries += [(f"{folder}/{i}.js", "1") for folder in folders for i in range(3)]
    result = run(make_zip(entries), extracted_files=2)
    assert extracted(run) == ["a.js", "src/build.js"]
    assert result.skipped_folders == {folder: 3 for folder in folders} | {"node_modules": 4}


def test_env_files_are_extracted_but_venv_folder_is_not(run):
    result = run(make_zip([(".env", "A=1"), ("config/.env.local", "B=2"), (".venv/lib/x.py", "1"),
                           ("api/.venv/.env", "C=3")]))
    assert extracted(run) == [".env", "config/.env.local"]
    assert result.skipped_folders == {".venv": 2}
    assert result.skipped_files_total == 0


def test_link_inside_skipped_folder_is_only_skipped(run):
    # npm and venv create such links. They are never extracted.
    result = run(make_zip([("a.js", "1"), special("node_modules/.bin/tool", stat.S_IFLNK)]))
    assert extracted(run) == ["a.js"]
    assert result.skipped_folders == {"node_modules": 1}


# --- Paths and special files ----------------------------------------------------

@pytest.mark.parametrize("name, code", [
    ("../evil.py", "path_traversal"),
    ("app/../../evil.py", "path_traversal"),
    ("app/../ok.py", "path_traversal"),
    ("..\\evil.py", "path_traversal"),
    ("node_modules/../../evil.py", "path_traversal"),
    ("../evil.png", "path_traversal"),
    ("/etc/evil.py", "absolute_path"),
    ("\\evil.py", "absolute_path"),
    ("C:\\evil.py", "absolute_path"),
    ("C:evil.py", "absolute_path"),
    ("//server/share/evil.py", "absolute_path"),
    ("app\\main.py", "bad_path"),
    ("evil.py\0.txt", "bad_path"),
    ("con.py", "bad_path"),
    ("app/NUL.tar.py", "bad_path"),
    ("app./main.py", "bad_path"),
    ("a.py:stream.txt", "bad_path"),
    ("a" * 500 + ".py", "bad_path"),
])
def test_bad_paths(run, name, code):
    assert_rejected(run, code, make_zip([("ok.py", "1"), (name, "x")]))
    assert extracted(run) == []   # refused before anything was extracted


@pytest.mark.parametrize("kind", [stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR])
def test_symlinks_and_special_files(run, kind):
    assert_rejected(run, "special_file", make_zip([("ok.py", "1"), special("link.py", kind, "/etc/passwd")]))
    assert extracted(run) == []


@pytest.mark.parametrize("names", [("a.js", "a.js"), ("A.js", "a.js"), ("a.js", "a.js/b.js"),
                                   ("a.js/b.js", "a.js"), ("a.js", "./a.js")])
@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_clashing_names(run, names):
    assert_rejected(run, "duplicate", make_zip([(name, "x") for name in names]))


# --- Size, count and ratio --------------------------------------------------------

def test_zip_bomb(run):
    bomb = make_zip([("zeros.txt", b"\0" * 10 * MB)])
    assert len(bomb) < 20_000
    assert_rejected(run, "ratio_too_high", bomb)
    assert extracted(run) == []


def test_zip_bomb_that_lies_about_its_size(run):
    # Declares 100 bytes. The declared numbers look harmless; the contents do not match.
    bomb = patch_headers(make_zip([("zeros.txt", b"\0" * 10 * MB)]), 22, 24, "<L", 100)
    assert_rejected(run, "corrupt", bomb)
    assert (run.target / "zeros.txt").stat().st_size <= 100


def test_limits_hold_on_real_bytes(run, monkeypatch):
    # Turn off the early check on declared sizes: extraction alone must stop.
    monkeypatch.setattr(zip_validator, "select_entries",
                        lambda infos, *rest: [(info, [info.filename]) for info in infos])
    assert_rejected(run, "ratio_too_high", make_zip([("zeros.txt", b"\0" * 10 * MB)]))
    assert (run.target / "zeros.txt").stat().st_size < 2 * MB


def test_total_size_holds_on_real_bytes(run, monkeypatch):
    monkeypatch.setattr(zip_validator, "select_entries",
                        lambda infos, *rest: [(info, [info.filename]) for info in infos])
    noise = random.Random(1).randbytes(300_000)
    assert_rejected(run, "too_much_data", make_zip([("a.txt", noise), ("b.txt", noise)]),
                    extracted_bytes=500_000)
    assert sum(p.stat().st_size for p in run.target.iterdir()) <= 500_000


def test_declared_total_too_large(run):
    assert_rejected(run, "too_much_data", make_zip([("a.txt", "x" * 60), ("b.txt", "y" * 60)]),
                    extracted_bytes=100)


def test_too_many_files(run):
    assert_rejected(run, "too_many_files", make_zip([(f"{i}.js", "") for i in range(5_001)]))
    assert extracted(run) == []


def test_exactly_the_file_limit(run):
    assert run(make_zip([(f"{i}.js", "") for i in range(5_000)])).files_extracted == 5_000


def test_too_many_entries_even_when_skipped(run, monkeypatch):
    data = make_zip([("a.js", "")] + [(f"node_modules/{i}", "") for i in range(50_000)])
    monkeypatch.setattr(zipfile, "ZipFile", None)   # refused before zipfile loads the list
    assert_rejected(run, "too_many_entries", data)


def test_zip_file_too_large(run):
    assert_rejected(run, "zip_too_large", make_zip([("a.js", "1")]), zip_bytes=50)


# --- Other malformed ZIPs -----------------------------------------------------------

def test_encrypted(run):
    assert_rejected(run, "encrypted", patch_headers(make_zip([("a.js", "1")]), 6, 8, "<H", 1))


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_other_compression(run, method):
    assert_rejected(run, "bad_compression", make_zip([("a.js", "1")], method))


@pytest.mark.parametrize("data, code", [
    (b"", "not_a_zip"),
    (b"hello" * 100, "not_a_zip"),
    (make_zip([("a.js", "1" * 50)])[:60], "not_a_zip"),
    (make_zip([]), "no_supported_files"),
    (make_zip([("logo.png", "1")]), "no_supported_files"),
])
def test_not_usable(run, data, code):
    assert_rejected(run, code, data)


def test_changed_contents(run):
    data = make_zip([("a.js", "hello")], zipfile.ZIP_STORED).replace(b"hello", b"HELLO")
    assert_rejected(run, "corrupt", data)


def test_zip64_end_record(run):
    data = make_zip([("a.js", "1")])
    locator = b"PK\x06\x07" + b"\0" * 16
    assert_rejected(run, "zip64", data[:-22] + locator + data[-22:])


def test_overlapping_entries(run):
    # Both list entries point at the same compressed data.
    noise = random.Random(1).randbytes(5_000)
    data = bytearray(make_zip([("a.js", noise), ("b.js", noise)]))
    second = data.rfind(b"PK\x01\x02")
    struct.pack_into("<L", data, second + 42, 0)
    data[second + 46:second + 50] = b"a.js"
    first = data.find(b"PK\x01\x02")
    data[first + 46:first + 50] = b"b.js"
    assert_rejected(run, "corrupt", bytes(data))


def test_random_damage_never_escapes_or_crashes(tmp_path):
    good = make_zip([("a/main.py", "print(1)\n" * 40), ("b.js", "x" * 300), ("logo.png", "p")])
    rng = random.Random(42)
    for i in range(400):
        data = bytearray(good)
        for _ in range(rng.randint(1, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        case = tmp_path / str(i)
        (case / "project").mkdir(parents=True)
        (case / "upload.zip").write_bytes(data)
        try:
            extract_zip(case / "upload.zip", case / "project")
        except ZipRejected:
            pass
        assert sorted(p.name for p in case.iterdir()) == ["project", "upload.zip"]
