"""Checks an uploaded project ZIP and extracts it with hard limits (PRD A2, A3).

Nothing the ZIP says about itself is trusted. Declared sizes are used only to stop
early; the real limits are enforced on the bytes that come out while extracting.
Files are only ever written as plain data. Nothing uploaded is run or imported.

Error messages are fixed texts. They never contain file contents.
"""

import re
import stat
import struct
import zipfile
import zlib
from dataclasses import dataclass, field

MB = 1024 * 1024


@dataclass(frozen=True)
class Limits:
    zip_bytes: int = 50 * MB          # size of the uploaded ZIP
    extracted_bytes: int = 200 * MB   # real bytes written, all files together
    extracted_files: int = 5_000      # files we extract
    zip_entries: int = 50_000         # all entries, skipped ones included
    ratio: int = 100                  # uncompressed : compressed
    path_chars: int = 400


# Folders that are never extracted and do not count toward extracted_files.
SKIPPED_FOLDERS = ("node_modules", ".git", "venv", ".venv", "__pycache__", "dist", "build")

ALLOWED_EXTENSIONS = frozenset({
    # JavaScript / TypeScript and Python
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".py", ".pyi", ".pyw",
    # Web pages and styles
    ".html", ".htm", ".css", ".scss", ".sass", ".less",
    # Configuration and dependency files
    ".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".properties", ".xml", ".lock", ".env",
    # Text
    ".txt", ".md", ".rst",
})
ALLOWED_NAMES = frozenset({
    "dockerfile", "makefile", "procfile", "pipfile", "license", "readme",
    ".gitignore", ".dockerignore", ".editorconfig", ".npmrc", ".babelrc", ".eslintrc",
    ".prettierrc", ".flake8",
})

MAX_LISTED_SKIPPED_FILES = 200
CHUNK = 64 * 1024

MESSAGES = {
    "zip_too_large": "The ZIP file is larger than the limit.",
    "not_a_zip": "This file is not a ZIP we can read.",
    "corrupt": "The ZIP is damaged, or its headers do not match its contents.",
    "zip64": "ZIP64 archives are not accepted. A project within the limits does not need this format.",
    "too_many_entries": "The ZIP has too many entries. Leave out folders such as node_modules and .git.",
    "too_many_files": "The project has too many files to check.",
    "too_much_data": "The project is too large once unpacked.",
    "ratio_too_high": "The ZIP is compressed far more than normal files are, like a zip bomb.",
    "path_traversal": "The ZIP has a path that points outside the project folder (../).",
    "absolute_path": "The ZIP has an absolute path.",
    "bad_path": "The ZIP has a file name that is not allowed.",
    "special_file": "The ZIP has a symbolic link or another special file.",
    "encrypted": "The ZIP has password-protected files.",
    "bad_compression": "The ZIP uses a compression method that is not accepted.",
    "duplicate": "The ZIP has two files with the same name, or names that clash.",
    "no_supported_files": "The ZIP has no files of a type we can check.",
    "write_failed": "A file could not be written to the temporary folder. Its path may be too long, "
                    "or the disk may be full.",
}


class ZipRejected(Exception):
    """The ZIP was refused. `entry` is the file name in the ZIP, for the user's page only."""

    def __init__(self, code, entry=None):
        super().__init__(code)   # only the fixed code, so a logged error reveals nothing
        self.code = code
        self.message = MESSAGES[code]
        self.entry = entry[:200] if entry else None


@dataclass
class ExtractResult:
    entries_total: int = 0
    files_extracted: int = 0
    bytes_extracted: int = 0
    skipped_folders: dict = field(default_factory=dict)   # folder name -> entries skipped
    skipped_files_total: int = 0
    skipped_files: list = field(default_factory=list)     # first MAX_LISTED_SKIPPED_FILES


# --- Entry count, before zipfile loads the list -------------------------------

def count_entries(zip_file, limit):
    """Count the entries by walking the ZIP's file list, stopping above `limit`.

    zipfile.ZipFile() builds an object for every entry at once, so a crafted ZIP with
    a huge list could use a lot of memory before we could count anything.
    """
    zip_file.seek(0, 2)
    size = zip_file.tell()
    tail_start = max(0, size - (22 + 65_535))
    zip_file.seek(tail_start)
    tail = zip_file.read()

    # Find the end record the same way zipfile does: no comment first, then search back.
    if len(tail) >= 22 and tail[-22:-18] == b"PK\x05\x06" and tail[-2:] == b"\0\0":
        pos = len(tail) - 22
    else:
        pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or len(tail) - pos < 22:
        raise ZipRejected("not_a_zip")
    if pos >= 20 and tail[pos - 20:pos - 16] == b"PK\x06\x07":
        raise ZipRejected("zip64")

    list_size = struct.unpack_from("<L", tail, pos + 12)[0]
    list_start = tail_start + pos - list_size
    if list_start < 0:
        raise ZipRejected("corrupt")

    zip_file.seek(list_start)
    count = done = 0
    while done < list_size:
        header = zip_file.read(46)
        if len(header) < 46 or header[:4] != b"PK\x01\x02":
            raise ZipRejected("corrupt")
        extra = sum(struct.unpack_from("<3H", header, 28))   # name + extra + comment
        zip_file.seek(extra, 1)
        done += 46 + extra
        count += 1
        if count > limit:
            raise ZipRejected("too_many_entries")
    return count


# --- Names --------------------------------------------------------------------

_WINDOWS_RESERVED = re.compile(r"(con|prn|aux|nul|conin\$|conout\$|(com|lpt)[0-9¹²³])", re.I)
_BAD_CHARS = re.compile(r'[<>:"|?*\x00-\x1f\x7f]')


def split_path(name, limits):
    """Return the parts of an entry's path, or refuse it if it could leave the folder."""
    slashed = name.replace("\\", "/")
    if slashed.startswith("/") or re.match(r"[A-Za-z]:", slashed):
        raise ZipRejected("absolute_path", name)
    parts = slashed.split("/")
    if ".." in parts:
        raise ZipRejected("path_traversal", name)
    if "\\" in name or "\0" in name or len(name) > limits.path_chars:
        raise ZipRejected("bad_path", name)
    return [part for part in parts if part not in ("", ".")]


def check_windows_names(parts, name):
    """Refuse names that Windows changes or treats as devices (CON, 'a.js.', 'a:b')."""
    for part in parts:
        if (_BAD_CHARS.search(part) or part[-1] in ". "
                or _WINDOWS_RESERVED.fullmatch(part.split(".")[0].strip())):
            raise ZipRejected("bad_path", name)


def is_special_file(info):
    """True for symlinks, devices, pipes and Windows reparse points."""
    kind = stat.S_IFMT(info.external_attr >> 16)
    return kind not in (0, stat.S_IFREG, stat.S_IFDIR) or bool(info.external_attr & 0x400)


def is_allowed_type(filename):
    lower = filename.lower()
    if lower in ALLOWED_NAMES or lower == ".env" or lower.startswith(".env."):
        return True
    return "." in lower and "." + lower.rsplit(".", 1)[1] in ALLOWED_EXTENSIONS


# --- Checks before extracting ---------------------------------------------------

def select_entries(infos, zip_size, limits, result):
    """Check every entry. Return [(info, parts)] for the files to extract."""
    selected = []
    files, folders = set(), set()
    declared = compressed = 0

    for info in infos:
        name = info.orig_filename   # the raw name; info.filename is cut at a null byte
        parts = split_path(name, limits)   # skipped entries must have clean paths too
        is_folder = name.endswith("/")

        parents = parts if is_folder else parts[:-1]
        skipped = next((p.lower() for p in parents if p.lower() in SKIPPED_FOLDERS), None)
        if skipped:
            result.skipped_folders[skipped] = result.skipped_folders.get(skipped, 0) + 1
            continue

        if is_special_file(info):
            raise ZipRejected("special_file", name)
        if is_folder or not parts:
            continue   # folders are created only when a file needs them
        if not is_allowed_type(parts[-1]):
            result.skipped_files_total += 1
            if len(result.skipped_files) < MAX_LISTED_SKIPPED_FILES:
                result.skipped_files.append(name)
            continue

        check_windows_names(parts, name)
        if info.flag_bits & 0x1:
            raise ZipRejected("encrypted", name)
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ZipRejected("bad_compression", name)

        # Windows and macOS ignore case, so A.js and a.js would be the same file.
        key = "/".join(parts).casefold()
        parent_keys = {"/".join(parts[:i]).casefold() for i in range(1, len(parts))}
        if key in files or key in folders or parent_keys & files:
            raise ZipRejected("duplicate", name)
        files.add(key)
        folders |= parent_keys

        selected.append((info, parts))
        if len(selected) > limits.extracted_files:
            raise ZipRejected("too_many_files")
        declared += info.file_size
        compressed += info.compress_size
        if declared > limits.extracted_bytes:
            raise ZipRejected("too_much_data")
        if info.file_size > limits.ratio * info.compress_size:
            raise ZipRejected("ratio_too_high", name)

    if compressed > zip_size:
        raise ZipRejected("corrupt")   # entries overlap: the same data used many times
    if not selected:
        raise ZipRejected("no_supported_files")
    return selected


# --- Extraction -----------------------------------------------------------------

def extract_zip(zip_path, target, limits=Limits()):
    """Check the ZIP at `zip_path` and extract the allowed files into the folder `target`.

    Raises ZipRejected. The caller owns `target` and deletes it, also after an error.
    """
    zip_size = zip_path.stat().st_size
    if zip_size > limits.zip_bytes:
        raise ZipRejected("zip_too_large")

    result = ExtractResult()
    try:
        with open(zip_path, "rb") as zip_file:
            result.entries_total = count_entries(zip_file, limits.zip_entries)
            with zipfile.ZipFile(zip_file) as archive:
                infos = archive.infolist()
                for info, parts in select_entries(infos, zip_size, limits, result):
                    _extract_file(archive, info, parts, target, zip_size, limits, result)
    except (zipfile.BadZipFile, zlib.error, struct.error, EOFError, ValueError,
            NotImplementedError, RuntimeError, OverflowError):
        # "from None": the library's own message is dropped, it can quote the ZIP.
        raise ZipRejected("corrupt") from None
    except OSError:
        raise ZipRejected("write_failed") from None
    return result


def _extract_file(archive, info, parts, target, zip_size, limits, result):
    path = target.joinpath(*parts)
    path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with archive.open(info) as source:
        try:
            out = open(path, "xb")   # "x": never overwrite an existing file
        except FileExistsError:
            raise ZipRejected("duplicate", info.orig_filename) from None
        with out:
            while chunk := source.read(CHUNK):   # also checks the size and CRC at the end
                written += len(chunk)
                result.bytes_extracted += len(chunk)
                if result.bytes_extracted > limits.extracted_bytes:
                    raise ZipRejected("too_much_data")
                if (written > limits.ratio * info.compress_size
                        or result.bytes_extracted > limits.ratio * zip_size):
                    raise ZipRejected("ratio_too_high", info.orig_filename)
                out.write(chunk)
    if written != info.file_size:
        raise ZipRejected("corrupt", info.orig_filename)
    result.files_extracted += 1
