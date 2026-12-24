"""Reads text files from the project, whatever encoding Windows tools saved them in.

PowerShell's `pip freeze > requirements.txt` writes UTF-16 with a byte order mark (BOM).
The encoding comes from the BOM; without one it is UTF-8. Files are only read as text.
"""

BOMS = ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"))
CANNOT_DECODE = "the text cannot be decoded (save the file as UTF-8)"


class CannotDecode(ValueError):
    """The file is not text in an encoding we can recognize."""


def decode(data):
    """Bytes to text without the BOM. In UTF-8, single bytes that are not valid (such as an
    accent saved in an old Windows encoding) become U+FFFD, so the rest is still read."""
    bom, encoding = next(((bom, name) for bom, name in BOMS if data.startswith(bom)), (b"", "utf-8"))
    try:
        text = data[len(bom):].decode(encoding, errors="replace" if encoding == "utf-8" else "strict")
    except UnicodeDecodeError:
        raise CannotDecode from None
    if "\0" in text:   # UTF-16 without a BOM, UTF-32, or not text at all
        raise CannotDecode
    return text


def read_text(path):
    return decode(path.read_bytes())


def convert_to_utf8(files):
    """Rewrite files of the temporary copy as plain UTF-8, line by line the same. Semgrep only
    understands UTF-8 and skips parts of other files without a message. Returns the files
    that cannot be decoded; they stay as they are."""
    failed = []
    for path in files:
        data = path.read_bytes()
        try:
            converted = decode(data).encode("utf-8")
        except CannotDecode:
            failed.append(path)
            continue
        if converted != data:
            path.write_bytes(converted)
    return failed
