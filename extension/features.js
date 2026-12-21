// URL feature extraction for BrowseShield AI (PRD P2).
// Every step follows docs/features.md exactly, so Phase 3 can repeat it in Python.
// No network calls. No use of new URL(): the parser below is our own, on purpose.

// Two-level public suffixes. Used by siteDomain() and num_subdomains.
// Keep this list identical to the one in docs/features.md.
const TWO_LEVEL_PUBLIC_SUFFIXES = [
  "ac.in", "ac.jp", "ac.nz", "ac.uk", "ac.za",
  "co.id", "co.il", "co.in", "co.jp", "co.kr", "co.nz", "co.th", "co.uk", "co.za",
  "com.ar", "com.au", "com.br", "com.cn", "com.eg", "com.hk", "com.mx", "com.my",
  "com.ng", "com.ph", "com.pk", "com.sa", "com.sg", "com.tr", "com.tw", "com.vn",
  "edu.au", "edu.br", "edu.cn", "edu.in",
  "gov.au", "gov.br", "gov.cn", "gov.in", "gov.uk", "gov.za",
  "net.au", "net.br", "net.cn", "net.in", "net.nz",
  "org.au", "org.br", "org.cn", "org.in", "org.nz", "org.uk", "org.za",
];

const SPECIAL_CHARS = "~!$%^*()_+=[]{}|;,'\"<>\\";

const SUSPICIOUS_KEYWORDS = [
  "login", "signin", "verify", "secure", "account", "update",
  "confirm", "password", "banking", "wallet", "suspend",
];

// Lowercase ASCII letters A-Z only. Other characters are left as they are.
function asciiLower(text) {
  return text.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

// Length in Unicode code points (same as len() in Python).
function codePointLength(text) {
  return Array.from(text).length;
}

function countChar(text, char) {
  return text.split(char).length - 1;
}

function countAsciiDigits(text) {
  return (text.match(/[0-9]/g) || []).length;
}

// Splits a URL string into its parts. See "URL parser" in docs/features.md.
function parseUrl(url) {
  let scheme = "";
  let rest = url;
  const sep = url.indexOf("://");
  if (sep !== -1 && /^[A-Za-z][A-Za-z0-9+.-]*$/.test(url.slice(0, sep))) {
    scheme = asciiLower(url.slice(0, sep));
    rest = url.slice(sep + 3);
  }

  const authorityEnd = rest.search(/[/?#]/);
  const authority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
  const afterAuthority = authorityEnd === -1 ? "" : rest.slice(authorityEnd);

  const at = authority.lastIndexOf("@");
  const userinfo = at === -1 ? "" : authority.slice(0, at);
  const hostport = at === -1 ? authority : authority.slice(at + 1);

  let host = hostport;
  let port = "";
  if (hostport.startsWith("[")) {
    const close = hostport.indexOf("]");
    if (close !== -1) {
      host = hostport.slice(0, close + 1);
      const tail = hostport.slice(close + 1);
      if (tail.startsWith(":")) port = tail.slice(1);
    }
  } else {
    const colon = hostport.indexOf(":");
    if (colon !== -1) {
      host = hostport.slice(0, colon);
      port = hostport.slice(colon + 1);
    }
  }

  const pathEnd = afterAuthority.search(/[?#]/);
  const path = pathEnd === -1 ? afterAuthority : afterAuthority.slice(0, pathEnd);
  let query = "";
  let fragment = "";
  const afterPath = pathEnd === -1 ? "" : afterAuthority.slice(pathEnd);
  if (afterPath.startsWith("?")) {
    const hash = afterPath.indexOf("#");
    query = hash === -1 ? afterPath.slice(1) : afterPath.slice(1, hash);
    fragment = hash === -1 ? "" : afterPath.slice(hash + 1);
  } else if (afterPath.startsWith("#")) {
    fragment = afterPath.slice(1);
  }

  return { scheme, rest, userinfo, host, port, path, query, fragment };
}

function isIpHost(host) {
  if (host.length > 2 && host.startsWith("[") && host.endsWith("]")) {
    const inner = host.slice(1, -1);
    return inner.includes(":") && /^[0-9A-Fa-f:.]+$/.test(inner);
  }
  const parts = host.split(".");
  return parts.length === 4 &&
    parts.every((p) => /^[0-9]{1,3}$/.test(p) && Number(p) <= 255);
}

// Number of labels that make up the public suffix: 2 if the last two labels
// are in TWO_LEVEL_PUBLIC_SUFFIXES (and there are at least 3 labels), else 1.
function publicSuffixLabelCount(labels) {
  if (labels.length >= 3) {
    const lastTwo = labels.slice(-2).join(".");
    if (TWO_LEVEL_PUBLIC_SUFFIXES.includes(lastTwo)) return 2;
  }
  return 1;
}

// The "site" a host belongs to: the public suffix plus one label.
// Example: "www.example.co.uk" -> "example.co.uk". IP hosts are returned as they are.
function siteDomain(host) {
  const lower = asciiLower(host);
  if (isIpHost(lower)) return lower;
  const labels = lower.split(".");
  const keep = publicSuffixLabelCount(labels) + 1;
  return labels.slice(-keep).join(".");
}

function countSubdomains(host) {
  const lower = asciiLower(host);
  if (isIpHost(lower)) return 0;
  const labels = lower.split(".");
  return Math.max(0, labels.length - publicSuffixLabelCount(labels) - 1);
}

// Returns the 18 URL features as a plain object of numbers (0/1 for yes/no).
function extractUrlFeatures(url) {
  const p = parseUrl(url);
  const lowerUrl = asciiLower(url);
  const hostIsIp = isIpHost(asciiLower(p.host));
  let specialCount = 0;
  for (const c of url) {
    if (SPECIAL_CHARS.includes(c)) specialCount += 1;
  }

  return {
    url_length: codePointLength(url),
    host_length: codePointLength(p.host),
    path_length: codePointLength(p.path),
    num_dots: countChar(url, "."),
    num_hyphens: countChar(url, "-"),
    num_hyphens_host: countChar(p.host, "-"),
    num_subdomains: countSubdomains(p.host),
    host_is_ip: hostIsIp ? 1 : 0,
    has_at_symbol: url.includes("@") ? 1 : 0,
    num_digits_url: countAsciiDigits(url),
    num_digits_host: countAsciiDigits(p.host),
    is_https: p.scheme === "https" ? 1 : 0,
    path_depth: p.path.split("/").filter((s) => s !== "").length,
    num_query_params: p.query.split("&").filter((s) => s !== "").length,
    num_special_chars: specialCount,
    num_suspicious_keywords: SUSPICIOUS_KEYWORDS.filter((k) => lowerUrl.includes(k)).length,
    has_port: p.port !== "" ? 1 : 0,
    has_double_slash_path: p.rest.includes("//") ? 1 : 0,
  };
}

// Lets Node's test runner load this file. Ignored in the browser.
if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    TWO_LEVEL_PUBLIC_SUFFIXES, SPECIAL_CHARS, SUSPICIOUS_KEYWORDS,
    parseUrl, isIpHost, siteDomain, countSubdomains, extractUrlFeatures,
  };
}
