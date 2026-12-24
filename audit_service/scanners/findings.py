"""The common finding format (PRD A6), masking of secrets, and the limits on findings."""

import re
from collections import Counter
from dataclasses import asdict, dataclass, field

SEVERITIES = ("Critical", "High", "Medium", "Low")
CONFIDENCES = ("High", "Medium", "Low")
MAX_FINDINGS = 500
MAX_PER_RULE = 50
MAX_EVIDENCE_CHARS = 300

TEST_FOLDERS = frozenset({"test", "tests", "__tests__", "spec", "specs"})
TEST_NOTE = "in a test folder, may be a sample value"


@dataclass
class Finding:
    rule_id: str
    name: str
    category: str
    severity: str
    confidence: str
    file: str
    line: int
    evidence: str   # always masked
    impact: str
    fix: str
    notes: list = field(default_factory=list)


# --- Masking --------------------------------------------------------------------

def mask(value):
    return f"[masked, {len(value)} characters]"


_KNOWN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY.*"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{12,}"
    r"|\b(?:gh[pousr]_|github_pat_|glpat-|[sr]k_(?:live|test)_|sk-|xox[a-z]-|AIza|SG\.|npm_)[A-Za-z0-9_.-]{8,}"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_.-]+")
_URL_LOGIN = re.compile(r"(://)([^\s/\"'`]+)(@)")   # up to the last @: a password can hold one
_LITERAL = re.compile(r"""(["'`])((?:(?!\1)[^\\\n]|\\.)*)(\1?)""")
# After one of these words, every quoted text on the line is hidden.
_SECRET_WORD = re.compile(
    r"pass(?:word|wd|phrase|code)|pwd|secret|token|credential|api[_-]?key|(?:private|access|encryption)[_-]?key"
    r"|bearer|authorization|identified by|(?<![a-z])(?:pw|pass|pin|auth|login|log_?in|sign_?in|cookie|session)(?![a-z])",
    re.I)
# Command options: "mysql -phunter2", "sshpass -p hunter2", "curl -u admin:hunter2".
_OPTION = re.compile(r"(\b(?:mysql\w*|mariadb\w*|sshpass|redis-cli|mongo\w*|docker login|sqlcmd|zip|unzip|7z)\b"
                     r"[^\n]*?\s-[pPa]\s*|\s(?:-u|--user)[ =]?(?=[^\s:\"'`]+:))([^\s\"'`]+)")
_SCHEME = re.compile(r"\b((?:bearer|basic)\s+)([^\s\"'`]+)", re.I)
_NAMED = re.compile(
    r"((?:pass(?:word|wd|phrase)?|pwd|secret|token|credential|api[_-]?key|private[_-]?key|access[_-]?key"
    r"|(?<![a-z])(?:pw|pin|auth|cookie|session)(?![a-z])|[?&]key(?==))"
    r"\w*[\"']?\]?\s*(?::\s*str\s*)?(?:=>|[:=]=*)\s*[rbf]?)"
    r"(\"(?:[^\"\\\n]|\\.)*\"?|'(?:[^'\\\n]|\\.)*'?|`(?:[^`\\\n]|\\.)*`?|[^\s,;)}\"'`]+)", re.I)
_LONG = re.compile(r"(?<![A-Za-z0-9_+/=-])(?=[A-Za-z0-9_+/=-]*[0-9])(?=[A-Za-z0-9_+/=-]*[A-Za-z])"
                   r"[A-Za-z0-9_+/=-]{20,}")
# Shorter text of letters and digits together, or a long number: may be a password or a PIN.
_MIXED = re.compile(r"(?<![A-Za-z0-9])(?:(?=[A-Za-z]*[0-9])(?=[0-9]*[A-Za-z])[A-Za-z0-9]{8,}|[0-9]{6,})(?![A-Za-z0-9])")


def _mask_named(match):
    value = match[2]
    if value[0] in "\"'`":
        inner = value.strip(value[0])
        if inner.startswith("[masked"):
            return match[0]
        return f"{match[1]}{value[0]}{mask(inner)}{value[0]}" if inner else match[0]
    if value.startswith("[masked") or value.lower() in ("true", "false", "none", "null", "undefined"):
        return match[0]
    return match[1] + mask(value)


def _looks_like_password(text):
    """A quoted text without spaces that mixes letters with digits or symbols. Paths and addresses are kept."""
    if len(text) < 6 or re.search(r"\s", text) or text.startswith(("/", "./", "../", "http:", "https:", "[masked")):
        return False
    return bool(re.search(r"[A-Za-z]", text) and re.search(r"[0-9!#$%^&*~]", text))


def _mask_literals(text):
    word = _SECRET_WORD.search(text)

    def hide(match):
        quote, inner, end = match.groups()
        after_word = word and match.start() >= word.end()
        if inner and not inner.startswith("[masked") and (after_word or _looks_like_password(inner)):
            return quote + mask(inner) + end
        if word and match.start() < word.start() < match.end():   # the word is inside: 'IDENTIFIED BY "x"'
            cut = word.end() - match.start(2)
            return quote + inner[:cut] + _LITERAL.sub(
                lambda m: m[1] + mask(m[2]) + m[3] if m[2] and m[3] else m[0], inner[cut:]) + end
        return match[0]

    return _LITERAL.sub(hide, text)


def mask_secrets(text, known_values=()):
    """Hide anything that looks like a secret. Prefers hiding too much over too little."""
    for value in sorted(known_values, key=len, reverse=True):
        text = text.replace(value, mask(value))
    text = _KNOWN.sub(lambda m: mask(m[0]), text)
    text = _URL_LOGIN.sub(lambda m: m[1] + mask(m[2]) + m[3], text)
    text = _OPTION.sub(lambda m: m[0] if m[2].startswith("[masked") else m[1] + mask(m[2]), text)
    text = _SCHEME.sub(lambda m: m[1] + mask(m[2]), text)
    text = _mask_literals(text)
    text = _NAMED.sub(_mask_named, text)
    text = _LONG.sub(lambda m: mask(m[0]), text)
    return _MIXED.sub(lambda m: mask(m[0]), text)


def mask_token(name):
    """A package name, unless it looks like a token someone pasted."""
    return mask(name) if _KNOWN.search(name) or (len(name) >= 20 and re.search(r"\d", name)) else name


_SECRET_VALUE = re.compile(
    r"(.*?(?:pass|pwd|secret|token|credential|key)\w*[\"'\]]*\s*(?::\s*[\w.\[\]| ]+?\s*=|=>|[:=])\s*(?:[rbfu]{0,2}(?=[\"'`]))?"
    r"[\"'`]{0,3})(.*?)[\"'`]*$", re.S | re.I)


def split_secret(matched):
    """Split what a secrets rule matched into (harmless start, secret value)."""
    url = re.match(r"([a-zA-Z][a-zA-Z0-9+.-]*://)(.*)@$", matched, re.S)
    if url:
        return url[1], url[2]
    named = _SECRET_VALUE.match(matched)
    if named and named[2] and not matched.startswith("-----"):
        return named[1].lstrip(), named[2]
    return "", matched


def secret_values(matched):
    """The texts to hide in other evidence: for a login in an address, also the password alone."""
    value = split_secret(matched)[1]
    return {value, value.partition(":")[2]} if matched.endswith("@") else {value}


def secret_evidence(matched):
    """Evidence for a secrets finding: only the name, never the value or the rest of the line."""
    start, value = split_secret(matched)
    if matched.startswith("-----BEGIN"):
        return "[masked private key]"
    quote = start[-1:] if start[-1:] in "\"'`" else ""
    return f"{start}{mask(value)}{quote}"


def shorten(text):
    text = text.strip()
    return text if len(text) <= MAX_EVIDENCE_CHARS else text[:MAX_EVIDENCE_CHARS] + " …"


# --- Limits ---------------------------------------------------------------------

def in_test_folder(path):
    return any(part.lower() in TEST_FOLDERS for part in path.split("/")[:-1])


def finish(findings):
    """Tag, sort and limit the findings. Returns the dict that goes into the answer."""
    # Two rules of one category on one line are one problem: keep the most severe.
    findings = sorted(findings, key=lambda f: (SEVERITIES.index(f.severity), CONFIDENCES.index(f.confidence),
                                               f.file, f.line, f.rule_id))
    unique = {}
    for finding in findings:
        extra = finding.evidence if finding.category == "dependencies" else ""
        unique.setdefault((finding.category, finding.file, finding.line, extra), finding)

    per_rule, shown, hidden = Counter(), [], Counter()
    for finding in unique.values():
        if in_test_folder(finding.file):
            finding.notes.append(TEST_NOTE)
        if per_rule[finding.rule_id] >= MAX_PER_RULE or len(shown) >= MAX_FINDINGS:
            hidden[finding.rule_id] += 1
            continue
        per_rule[finding.rule_id] += 1
        shown.append(finding)

    counts = Counter(finding.severity for finding in unique.values())
    total_hidden = sum(hidden.values())
    return {
        "findings_total": len(unique),
        "severity_counts": {severity: counts[severity] for severity in SEVERITIES},
        "findings": [asdict(finding) for finding in shown],
        "not_shown": {"total": total_hidden, "by_rule": dict(hidden),
                      "message": f"{total_hidden} more not shown" if total_hidden else ""},
    }
