"""URL features for BrowseShield AI, in Python.

extract_url_features() follows docs/features.md exactly, like extension/features.js,
so both give the same numbers for the same string.
normalize_url() puts a raw URL into the form Chrome shows in tab.url
(docs/features.md section 7). Standard library only.
"""

import encodings.idna
import ipaddress
import re

# Keep identical to extension/features.js and docs/features.md section 3.2.
TWO_LEVEL_PUBLIC_SUFFIXES = [
    "ac.in", "ac.jp", "ac.nz", "ac.uk", "ac.za",
    "co.id", "co.il", "co.in", "co.jp", "co.kr", "co.nz", "co.th", "co.uk", "co.za",
    "com.ar", "com.au", "com.br", "com.cn", "com.eg", "com.hk", "com.mx", "com.my",
    "com.ng", "com.ph", "com.pk", "com.sa", "com.sg", "com.tr", "com.tw", "com.vn",
    "edu.au", "edu.br", "edu.cn", "edu.in",
    "gov.au", "gov.br", "gov.cn", "gov.in", "gov.uk", "gov.za",
    "net.au", "net.br", "net.cn", "net.in", "net.nz",
    "org.au", "org.br", "org.cn", "org.in", "org.nz", "org.uk", "org.za",
]

SPECIAL_CHARS = "~!$%^*()_+=[]{}|;,'\"<>\\"

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update",
    "confirm", "password", "banking", "wallet", "suspend",
]

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "num_dots", "num_hyphens",
    "num_hyphens_host", "num_subdomains", "host_is_ip", "has_at_symbol",
    "num_digits_url", "num_digits_host", "is_https", "path_depth",
    "num_query_params", "num_special_chars", "num_suspicious_keywords",
    "has_port", "has_double_slash_path",
]

_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
_IPV4_PART_RE = re.compile(r"^[0-9]{1,3}$")
_IPV6_INNER_RE = re.compile(r"^[0-9A-Fa-f:.]+$")


def ascii_lower(text):
    """Lowercase ASCII A-Z only (docs/features.md section 1)."""
    return text.translate(_ASCII_LOWER)


def count_ascii_digits(text):
    return sum(1 for c in text if "0" <= c <= "9")


def _first_index(text, chars):
    positions = [text.find(c) for c in chars if c in text]
    return min(positions) if positions else -1


# ---------------------------------------------------------------------------
# Section 2: URL parser (same steps as parseUrl in extension/features.js)
# ---------------------------------------------------------------------------

def parse_url(url):
    scheme = ""
    rest = url
    sep = url.find("://")
    if sep != -1 and _SCHEME_RE.match(url[:sep]):
        scheme = ascii_lower(url[:sep])
        rest = url[sep + 3:]

    end = _first_index(rest, "/?#")
    authority = rest if end == -1 else rest[:end]
    after_authority = "" if end == -1 else rest[end:]

    at = authority.rfind("@")
    userinfo = "" if at == -1 else authority[:at]
    hostport = authority if at == -1 else authority[at + 1:]

    host = hostport
    port = ""
    if hostport.startswith("["):
        close = hostport.find("]")
        if close != -1:
            host = hostport[:close + 1]
            tail = hostport[close + 1:]
            if tail.startswith(":"):
                port = tail[1:]
    else:
        colon = hostport.find(":")
        if colon != -1:
            host = hostport[:colon]
            port = hostport[colon + 1:]

    path_end = _first_index(after_authority, "?#")
    path = after_authority if path_end == -1 else after_authority[:path_end]
    tail = "" if path_end == -1 else after_authority[path_end:]
    query = ""
    fragment = ""
    if tail.startswith("?"):
        hash_pos = tail.find("#")
        query = tail[1:] if hash_pos == -1 else tail[1:hash_pos]
        fragment = "" if hash_pos == -1 else tail[hash_pos + 1:]
    elif tail.startswith("#"):
        fragment = tail[1:]

    return {"scheme": scheme, "rest": rest, "userinfo": userinfo, "host": host,
            "port": port, "path": path, "query": query, "fragment": fragment}


# ---------------------------------------------------------------------------
# Section 3: helpers
# ---------------------------------------------------------------------------

def is_ip_host(host):
    if len(host) > 2 and host.startswith("[") and host.endswith("]"):
        inner = host[1:-1]
        return ":" in inner and bool(_IPV6_INNER_RE.match(inner))
    parts = host.split(".")
    return len(parts) == 4 and all(_IPV4_PART_RE.match(p) and int(p) <= 255 for p in parts)


def _public_suffix_label_count(labels):
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL_PUBLIC_SUFFIXES:
        return 2
    return 1


def site_domain(host):
    lower = ascii_lower(host)
    if is_ip_host(lower):
        return lower
    labels = lower.split(".")
    keep = _public_suffix_label_count(labels) + 1
    return ".".join(labels[-keep:])


def count_subdomains(host):
    lower = ascii_lower(host)
    if is_ip_host(lower):
        return 0
    labels = lower.split(".")
    return max(0, len(labels) - _public_suffix_label_count(labels) - 1)


# ---------------------------------------------------------------------------
# Section 4: the 18 URL features
# ---------------------------------------------------------------------------

def extract_url_features(url):
    p = parse_url(url)
    lower_url = ascii_lower(url)
    return {
        "url_length": len(url),
        "host_length": len(p["host"]),
        "path_length": len(p["path"]),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_hyphens_host": p["host"].count("-"),
        "num_subdomains": count_subdomains(p["host"]),
        "host_is_ip": 1 if is_ip_host(ascii_lower(p["host"])) else 0,
        "has_at_symbol": 1 if "@" in url else 0,
        "num_digits_url": count_ascii_digits(url),
        "num_digits_host": count_ascii_digits(p["host"]),
        "is_https": 1 if p["scheme"] == "https" else 0,
        "path_depth": len([s for s in p["path"].split("/") if s != ""]),
        "num_query_params": len([s for s in p["query"].split("&") if s != ""]),
        "num_special_chars": sum(1 for c in url if c in SPECIAL_CHARS),
        "num_suspicious_keywords": sum(1 for k in SUSPICIOUS_KEYWORDS if k in lower_url),
        "has_port": 1 if p["port"] != "" else 0,
        "has_double_slash_path": 1 if "//" in p["rest"] else 0,
    }


# ---------------------------------------------------------------------------
# Section 7: Chrome-style normalization (http and https only)
# ---------------------------------------------------------------------------

_C0_OR_SPACE = "".join(chr(i) for i in range(0x21))
_DEFAULT_PORTS = {"http": "80", "https": "443"}
_FORBIDDEN_DOMAIN_CHARS = set("\x00\t\n\r #/:<>?@[\\]^|%\x7f") | {chr(i) for i in range(0x20)}

# Characters percent-encoded in each part, in addition to C0 controls and
# everything above U+007E (WHATWG URL Standard percent-encode sets).
_PATH_SET = set(' "#<>?`{}')
_QUERY_SET = set(" \"#<>'")
_FRAGMENT_SET = set(' "<>`')
_USERINFO_SET = set(' "#<>?`{}/:;=@[\\]^|')


def _percent_encode(text, extra):
    out = []
    for c in text:
        if ord(c) < 0x20 or ord(c) > 0x7E or c in extra:
            out.append("".join(f"%{b:02X}" for b in c.encode("utf-8")))
        else:
            out.append(c)
    return "".join(out)


def _percent_decode(text):
    raw = text.encode("utf-8")
    out = bytearray()
    i = 0
    while i < len(raw):
        if raw[i] == 0x25 and i + 2 < len(raw) and re.match(rb"[0-9A-Fa-f]{2}", raw[i + 1:i + 3]):
            out.append(int(raw[i + 1:i + 3], 16))
            i += 3
        else:
            out.append(raw[i])
            i += 1
    return out.decode("utf-8", errors="strict")


def _parse_ipv4_number(part):
    if part == "":
        return None
    base = 10
    if part[:2] in ("0x", "0X"):
        part, base = part[2:], 16
    elif len(part) > 1 and part[0] == "0":
        part, base = part[1:], 8
    if part == "":
        return 0
    digits = {10: "0123456789", 16: "0123456789abcdefABCDEF", 8: "01234567"}[base]
    if not all(c in digits for c in part):
        return None
    return int(part, base)


def _ends_in_number(host):
    parts = host.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts = parts[:-1]
    last = parts[-1]
    if last != "" and all(c in "0123456789" for c in last):
        return True
    return last[:2] in ("0x", "0X") and all(c in "0123456789abcdefABCDEF" for c in last[2:])


def _parse_ipv4(host):
    parts = host.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts = parts[:-1]
    if len(parts) > 4:
        return None
    numbers = [_parse_ipv4_number(p) for p in parts]
    if any(n is None for n in numbers):
        return None
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    value = numbers[-1]
    for i, n in enumerate(numbers[:-1]):
        value += n * 256 ** (3 - i)
    return ".".join(str((value >> s) & 255) for s in (24, 16, 8, 0))


def _normalize_host(host):
    if host.startswith("["):
        if not host.endswith("]"):
            return None
        try:
            return "[" + ipaddress.IPv6Address(host[1:-1]).compressed + "]"
        except ValueError:
            return None
    try:
        domain = _percent_decode(host)
    except UnicodeDecodeError:
        return None
    if domain.isascii():
        domain = ascii_lower(domain)
    else:
        try:
            labels = [encodings.idna.ToASCII(label).decode("ascii") if label else ""
                      for label in domain.split(".")]
        except UnicodeError:
            return None
        domain = ascii_lower(".".join(labels))
    if domain == "" or any(c in _FORBIDDEN_DOMAIN_CHARS for c in domain):
        return None
    if _ends_in_number(domain):
        return _parse_ipv4(domain)
    return domain


def _normalize_path(path):
    segments = path.split("/")[1:] if path.startswith("/") else path.split("/")
    out = []
    for i, seg in enumerate(segments):
        last = i == len(segments) - 1
        low = ascii_lower(seg)
        if low in (".", "%2e"):
            if last:
                out.append("")
        elif low in ("..", ".%2e", "%2e.", "%2e%2e"):
            if out:
                out.pop()
            if last:
                out.append("")
        else:
            out.append(_percent_encode(seg, _PATH_SET))
    return "/" + "/".join(out)


def normalize_url(url):
    """Return url in Chrome's tab.url form, or None if it is not a valid http(s) URL."""
    url = url.strip(_C0_OR_SPACE)
    url = url.replace("\t", "").replace("\n", "").replace("\r", "")
    colon = url.find(":")
    if colon == -1 or not _SCHEME_RE.match(url[:colon]):
        return None
    scheme = ascii_lower(url[:colon])
    if scheme not in _DEFAULT_PORTS:
        return None
    rest = url[colon + 1:]

    fragment = None
    hash_pos = rest.find("#")
    if hash_pos != -1:
        rest, fragment = rest[:hash_pos], rest[hash_pos + 1:]
    query = None
    q_pos = rest.find("?")
    if q_pos != -1:
        rest, query = rest[:q_pos], rest[q_pos + 1:]
    rest = rest.replace("\\", "/").lstrip("/")

    slash = rest.find("/")
    authority = rest if slash == -1 else rest[:slash]
    path = "/" if slash == -1 else rest[slash:]

    at = authority.rfind("@")
    userinfo = "" if at == -1 else authority[:at]
    hostport = authority if at == -1 else authority[at + 1:]

    port = ""
    if hostport.startswith("["):
        close = hostport.find("]")
        if close == -1:
            return None
        host, tail = hostport[:close + 1], hostport[close + 1:]
        if tail and not tail.startswith(":"):
            return None
        port = tail[1:]
    else:
        colon = hostport.find(":")
        host = hostport if colon == -1 else hostport[:colon]
        port = "" if colon == -1 else hostport[colon + 1:]

    if port:
        if not port.isascii() or not port.isdigit() or int(port) > 65535:
            return None
        port = str(int(port))
        if port == _DEFAULT_PORTS[scheme]:
            port = ""

    host = _normalize_host(host)
    if host is None:
        return None

    out = scheme + "://"
    if userinfo:
        user, _, password = userinfo.partition(":")
        out += _percent_encode(user, _USERINFO_SET)
        if password:
            out += ":" + _percent_encode(password, _USERINFO_SET)
        out += "@"
    out += host + (":" + port if port else "") + _normalize_path(path)
    if query is not None:
        out += "?" + _percent_encode(query, _QUERY_SET)
    if fragment is not None:
        out += "#" + _percent_encode(fragment, _FRAGMENT_SET)
    return out
