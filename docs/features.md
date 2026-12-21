# BrowseShield AI: feature and rule definitions

This file defines every URL feature (PRD P2) and page rule (PRD P4) exactly.
`extension/features.js` and `extension/rules.js` follow it. In Phase 3 the URL
features are re-implemented in Python for training, and both versions must give
the same numbers for the same input string. The shared test cases are in
`tests/fixtures/url_cases.json`; the Python tests should load that same file.

## 1. General conventions

- **Input** is the URL string exactly as given. No trimming, no decoding of `%xx`,
  no Unicode normalization, no punycode conversion.
- **Length** means the number of Unicode code points. Python: `len(s)`.
  JavaScript: `Array.from(s).length` (not `s.length`, which counts UTF-16 units,
  so an emoji would count as 2).
- **Lowercase** means ASCII lowercase only: `A`-`Z` become `a`-`z`, every other
  character is unchanged. Python: `s.translate(str.maketrans(string.ascii_uppercase, string.ascii_lowercase))`.
  Do not use `str.lower()` / `toLowerCase()`, which also change non-ASCII letters.
- **Digit** means an ASCII digit `0`-`9` only. Do not use Python `str.isdigit()`,
  which also accepts other Unicode digits.
- **"Count of X in s"** means non-overlapping occurrences of the single character X.
- Yes/no features are the numbers `1` (yes) and `0` (no). All features are integers.

## 2. URL parser

The parser is deliberately simple and does **not** use `new URL()` (JavaScript)
or `urllib.parse` (Python), because those two disagree on edge cases.
Apply these steps in order to the input string `url`:

1. **Scheme.** Find the first occurrence of `://`. If it exists and the text
   before it matches the regex `^[A-Za-z][A-Za-z0-9+.-]*$`, then
   `scheme` = that text, lowercased, and `rest` = everything after `://`.
   Otherwise `scheme` = `""` and `rest` = the whole `url`.
2. **Authority.** `authority` = `rest` up to (not including) the first `/`, `?`
   or `#`. If none of these appear, `authority` = all of `rest`.
   `after_authority` = the remaining part of `rest`, starting at that character
   (or `""`).
3. **User info.** If `authority` contains `@`, split at the **last** `@`:
   `userinfo` = the part before it, `hostport` = the part after it.
   Otherwise `userinfo` = `""` and `hostport` = `authority`.
4. **Host and port.**
   - If `hostport` starts with `[` and contains `]`: `host` = from the start up to
     and including the first `]`. If the text after that `]` starts with `:`,
     `port` = the text after that `:`; otherwise `port` = `""`.
   - If `hostport` starts with `[` but has no `]`: `host` = `hostport`, `port` = `""`.
   - Otherwise, if `hostport` contains `:`, split at the **first** `:`:
     `host` = before, `port` = after. If there is no `:`, `host` = `hostport`, `port` = `""`.
   - `host` keeps its original letter case. Lowercase it only where a step below says so.
5. **Path.** `path` = `after_authority` up to (not including) the first `?` or `#`
   (all of it if neither appears). So `path` is `""` or starts with `/`.
6. **Query and fragment.** Let `tail` = what follows `path`.
   - If `tail` starts with `?`: `query` = the text after `?` up to (not including)
     the first `#`; `fragment` = the text after that `#` (or `""`).
   - If `tail` starts with `#`: `query` = `""`, `fragment` = the text after `#`.
   - Otherwise both are `""`.

Example: `https://user:pass@Shop.Example.com:8443/a/b?x=1#frag` gives
scheme `https`, userinfo `user:pass`, host `Shop.Example.com`, port `8443`,
path `/a/b`, query `x=1`, fragment `frag`.

## 3. Helper definitions

### 3.1 IP host (`is_ip_host(h)`)

`h` is the host, lowercased. It is an IP host if **either**:

- **IPv6:** `h` is longer than 2 characters, starts with `[`, ends with `]`, and
  the text between them contains at least one `:` and consists only of the
  characters `0-9 a-f A-F : .`; **or**
- **IPv4:** splitting `h` on `.` gives exactly 4 parts, and each part is 1 to 3
  ASCII digits with a value from 0 to 255 (leading zeros allowed, e.g. `010`).

Anything else is not an IP host. For example `256.1.1.1`, `1.2.3`, `0x7f.0.0.1`
and `2130706433` are not. (Chrome rewrites those odd forms to dotted decimal
before the extension sees them, so they do not matter in the extension.)

### 3.2 Two-level public suffixes

A fixed list. Python must copy it exactly (same 52 entries):

```
ac.in   ac.jp   ac.nz   ac.uk   ac.za
co.id   co.il   co.in   co.jp   co.kr   co.nz   co.th   co.uk   co.za
com.ar  com.au  com.br  com.cn  com.eg  com.hk  com.mx  com.my
com.ng  com.ph  com.pk  com.sa  com.sg  com.tr  com.tw  com.vn
edu.au  edu.br  edu.cn  edu.in
gov.au  gov.br  gov.cn  gov.in  gov.uk  gov.za
net.au  net.br  net.cn  net.in  net.nz
org.au  org.br  org.cn  org.in  org.nz  org.uk  org.za
```

This is not the full Public Suffix List. A suffix that is not listed counts as
one label. For example `example.com.ua` gives site `com.ua`. That's a known
limitation.

### 3.3 Labels and public suffix size

`labels` = the lowercased host split on `.` (every part counts, including empty
parts, e.g. `a..b` has 3 labels).

`suffix_labels` = 2 if `labels` has at least 3 entries **and** the last two
labels joined by `.` are in the list in 3.2; otherwise 1.

### 3.4 Site (`site_domain(host)`)

Used by the page rules to decide "same site".

- If the lowercased host is an IP host: the site is the lowercased host.
- Otherwise: the last `suffix_labels + 1` labels joined by `.` (or all labels if
  there are fewer).

Examples: `www.example.co.uk` gives `example.co.uk`, `login.example.com` gives
`example.com`, `co.uk` gives `co.uk`, and `localhost` gives `localhost`.

## 4. URL features (18)

Order matters: the extension and the model use this order.

| # | Name | Definition | Edge cases |
|---|---|---|---|
| 1 | `url_length` | Length of `url`. | Code points, see section 1. |
| 2 | `host_length` | Length of `host` (IPv6 brackets included). | `""` gives 0. |
| 3 | `path_length` | Length of `path` (leading `/` included). | No path gives 0. |
| 4 | `num_dots` | Count of `.` in `url`. | Whole URL, including query. |
| 5 | `num_hyphens` | Count of `-` in `url`. | |
| 6 | `num_hyphens_host` | Count of `-` in `host`. | Punycode `xn--` counts 2. |
| 7 | `num_subdomains` | 0 if `host` is an IP host; else `max(0, len(labels) - suffix_labels - 1)`. | `example.com` gives 0, `www.example.co.uk` gives 1. |
| 8 | `host_is_ip` | 1 if `host` is an IP host (3.1), else 0. | |
| 9 | `has_at_symbol` | 1 if `@` appears anywhere in `url`, else 0. | Also counts `@` in path or query. |
| 10 | `num_digits_url` | Count of ASCII digits in `url`. | Port digits included. |
| 11 | `num_digits_host` | Count of ASCII digits in `host`. | Port not included. |
| 12 | `is_https` | 1 if `scheme` == `https` (after lowercasing), else 0. | No scheme gives 0. |
| 13 | `path_depth` | Number of non-empty parts when `path` is split on `/`. | `/a//b/` gives 2, `/` gives 0. |
| 14 | `num_query_params` | Number of non-empty parts when `query` is split on `&`. | `a=1&&b=2` gives 2, a bare `?` gives 0. |
| 15 | `num_special_chars` | Count of characters of `url` that are in the set below. | Every occurrence counts. |
| 16 | `num_suspicious_keywords` | Number of keywords from the list below that appear as a substring of the lowercased `url`. | Each keyword counts at most once; `accounts` matches `account`. |
| 17 | `has_port` | 1 if `port` is not `""`, else 0. | `host:` with nothing after gives 0. |
| 18 | `has_double_slash_path` | 1 if `rest` (from step 1) contains `//`, else 0. | Covers path, query and fragment. With no scheme, `rest` is the whole URL. |

**Special character set** (23 characters; letters, digits, `.`, `-`, `/`, `:`,
`?`, `#`, `&`, `@` are **not** in it):

```
~ ! $ % ^ * ( ) _ + = [ ] { } | ; , ' " < > \
```

**Suspicious keywords** (11, all lowercase):

```
login signin verify secure account update confirm password banking wallet suspend
```

## 5. Page rules (extension only)

These run in the content script on the live page, **only when the popup asks**,
so content added after page load is included. They are not model features, and
Phase 3 does not need a Python version. Each rule returns `fired` (true/false)
and the counts behind it. All rules together report their run time in ms.

"Resolve" means `new URL(value, pageUrl)` in the browser. A link or action is
**http(s)** if the resolved protocol is `http:` or `https:`. Its site is
`site_domain(host)` with `host` taken from section 2 applied to the resolved URL.
`pageSite` = `site_domain` of the page URL's host.

| Rule | Fires when | Counts reported | Edge cases |
|---|---|---|---|
| `password_field` | At least one `input[type="password" i]` exists. | `password_fields` | `type` is matched case-insensitively. Hidden password inputs also count. |
| `form_cross_domain` | At least one `<form>` has an http(s) action whose site is not `pageSite`. | `forms`, `cross_domain_forms` | Missing or blank `action` means the same page and is skipped. Actions that fail to resolve, or are not http(s) (`mailto:`, `javascript:`), are skipped. `formaction` on buttons and `<base href>` are not considered. |
| `hidden_iframe` | At least one `<iframe>` has computed `display: none`, or computed `visibility: hidden`, or `clientWidth <= 1`, or `clientHeight <= 1`. | `iframes`, `hidden_iframes` | `clientWidth`/`clientHeight` leave out the border, so a `width="0" height="0"` iframe with a default border is caught. An iframe inside a hidden parent has client size 0 and is caught. Normal sites often have hidden analytics iframes, so this rule alone is weak. |
| `ip_host` | The page URL's host is an IP host (3.1). | none | Same test as `host_is_ip`. |
| `many_external_links` | Among `<a href>` links that resolve to http(s), at least **10** exist and at least **80%** have a site other than `pageSite`. | `http_links`, `external_links` | `href` values starting with `#` (after trimming) are skipped. `mailto:`, `tel:`, `javascript:` and unresolvable links are skipped. 10 and 80% are first values, to be tuned in Phase 5. |

## 6. Notes for Phase 3

- Chrome normalizes `tab.url` before the extension sees it. It lowercases the
  scheme and host, adds `/` after a bare host (`http://example.com` becomes
  `http://example.com/`), converts non-ASCII hosts to punycode and
  percent-encodes non-ASCII characters in the path. Dataset URLs are raw.
  To make training values match live values, Phase 3 should put each dataset
  URL into the same normalized form before computing features. How to do that
  without a browser is a Phase 3 decision.
- `tests/fixtures/url_cases.json` holds 17 URLs with hand-computed expected
  values for all 18 features. The Python implementation must pass all of them.
