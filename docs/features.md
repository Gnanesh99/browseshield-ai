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
| `many_external_links` | Among `<a href>` links that resolve to http(s), at least **10** exist and at least **80%** have a site other than `pageSite`. | `http_links`, `external_links` | `href` values starting with `#` (after trimming) are skipped. `mailto:`, `tel:`, `javascript:` and unresolvable links are skipped. 10 and 80% are first values; Phase 5 kept them, because the page rules cannot be measured on the URL-only dataset. |
| `brand_lookalike` | The page address uses a brand name or a look-alike of it, on a site that is not the brand's (section 9). | `brands_matched`, `lookalike_tokens`, plus `matches` | Address only; also run on dataset URLs in the evaluation. |
| `brand_content` | A brand is named (whole word, any case) in the page title, the first `<h1>`, or the area around a password field (its `<form>`, or the input's grandparent if there is no form: text, button labels, image `alt`, `aria-label`), and the page's site is not one of that brand's official sites. | `brands_mentioned`, plus `brands` | Each text source is cut at 5,000 characters. A brand named only elsewhere in the body is not counted. |

## 6. Notes for Phase 3

- Chrome normalizes `tab.url` before the extension sees it, and dataset URLs are
  raw. Phase 3 therefore runs every dataset URL through `normalize_url`
  (section 7) before computing features.
- `tests/fixtures/url_cases.json` holds 17 URLs with hand-computed expected
  values for all 18 features. The Python implementation must pass all of them.

## 7. URL normalization (`normalize_url`, Python, Phase 3)

Chrome shows `tab.url` in a normalized form, so the extension always computes
features on normalized URLs. Training data must be in the same form.
`ml/features.py` `normalize_url(url)` follows the WHATWG URL Standard (which
Chrome follows for http and https) and returns `None` if the URL is rejected.
The features (section 4) are then computed on the returned string.

1. Remove leading and trailing characters with code point `<= U+0020`. Remove
   every tab, LF and CR anywhere in the string.
2. The scheme is the text before the first `:`. It must match
   `^[A-Za-z][A-Za-z0-9+.-]*$` and, lowercased, be `http` or `https`.
   Otherwise reject.
3. In the rest: the fragment is everything after the first `#`; then the query
   is everything after the first `?`. What remains has every `\` replaced by `/`
   and its leading `/` characters removed.
4. The authority is up to the first `/`; the path is from that `/` (or `/` if
   there is none). User info is split off at the last `@`.
5. Host and port: an `[...]` host must close with `]`; otherwise the port starts at
   the first `:`. The port must be ASCII digits and `<= 65535`; leading zeros are
   dropped; the default port (80 for http, 443 for https) is removed.
6. Host:
   - `[IPv6]` is rewritten in compressed lowercase form (`[2001:DB8:0::1]` becomes `[2001:db8::1]`).
   - Otherwise percent-decode it. An ASCII host is lowercased. A non-ASCII host
     is converted label by label to punycode (`xn--...`, Python's IDNA 2003
     codec) and lowercased.
   - Reject an empty host or one containing any of: C0 controls, space, `# / : < > ? @ [ \ ] ^ | %`, U+007F.
   - If the last label (ignoring one trailing empty label) is all digits or
     `0x` + hex digits, the host must parse as IPv4 in any WHATWG form
     (decimal, octal with leading `0`, hex with `0x`, 1 to 4 parts) and is rewritten as
     dotted decimal (`0x7f.0.0.1` and `2130706433` both become `127.0.0.1`).
     If it does not parse, reject.
7. Path: split on `/`. Segments `.` and `%2e` (any case) are dropped; `..`,
   `.%2e`, `%2e.`, `%2e%2e` remove the previous segment. If such a segment is the
   last one, the path ends with `/`. Other segments are percent-encoded.
8. Percent-encoding: characters `< U+0020` or `> U+007E`, plus the set for the
   part, become `%XX` per UTF-8 byte, uppercase hex. Existing `%XX` stays.
   Path: `` space " # < > ? ` { } ``. Query: `` space " # < > ' ``.
   Fragment: `` space " < > ` ``. User info: `` space " # < > ? ` { } / : ; = @ [ \ ] ^ | ``.
9. Output: `scheme://` + user info and `@` (if any) + host + `:port` (if any) +
   path + `?query` (if a `?` was present, even if empty) + `#fragment` (if a
   `#` was present).

**Checked against Chromium.** Phase 3 compares `normalize_url` with
`new URL(url).href` in Chromium for every dataset URL and keeps only URLs where
both agree. The agreement rate is in `docs/results.md`. One known difference:
Chromium accepts a space inside a host (it becomes `%20`); `normalize_url`
rejects it.

## 8. Model file and `model.js` (Phase 4)

`ml/export_model.py` writes `extension/model/model.json` from the trained scikit-learn
Random Forest:

- `format_version` (1), `feature_names` (the 18 features of section 4, in order),
  `n_trees`, `max_depth`.
- `trees`: one object per tree, with parallel arrays indexed by node id:
  `left`, `right` (child ids, `-1` at a leaf), `feature` (index into `feature_names`,
  `-1` at a leaf), `threshold`, `p` (probability of phishing at a leaf, `0` elsewhere).

`extension/model.js` `predictProbability(model, features)`:

1. `features` is the object from `extractUrlFeatures(url)`. Its keys must equal
   `feature_names` in the same order, otherwise it throws.
2. For each tree, start at node 0. While `left[node] != -1`: go to `left[node]` if
   `x[feature[node]] <= threshold[node]`, else to `right[node]`.
3. Return the sum of `p` at the reached leaves divided by the number of trees.

This equals scikit-learn's `predict_proba(X)[:, 1]` (checked in `tests/model.test.js`).
`loadModel()` reads the file with `fetch(chrome.runtime.getURL("model/model.json"))`, a
file inside the installed extension, so no network call is made. Only the popup and the
service worker read it; it is not in `web_accessible_resources`.

## 9. Brand look-alike check (`brand.js`, Phase 5)

`BRANDS` in `extension/brand.js` lists 30 brands. Each has a display `name`, address
`keys` (lowercase `a-z0-9`), page-text `mentions`, `official` site domains (as
`site_domain()` returns them), and optionally `others`: hosts of different companies
with a similar name (PayPay, Japan, for PayPal), never matched to that brand.

`checkBrandHost(url)`:

1. Take the host (after the last `@`, without the port, lowercased). IP hosts are skipped.
2. **Tokens:** drop the public suffix (one label, or two for a two-level suffix from 3.2).
   For each remaining label, the tokens are each `-`-separated part, the label itself,
   and the label with `-` removed. Tokens shorter than 3 characters are dropped.
3. **Look-alike spellings of a token:** each character is replaced by every option in
   `0→o`, `1→l or i`, `3→e`, `4→a`, `5→s`, `7→t`, `8→b`, `!→i or l`, `|→l or i`
   (every combination, at most 64), then `rn→m` and `vv→w` are applied to each. The token
   itself is always included.
4. For each brand whose `official` list does not hold the host's site, and whose
   `others` does not hold the host or a parent of it, a token matches a key as:
   - **exact**: the token equals the key;
   - **lookalike**: a spelling from step 3 equals the key; or, for keys of **6 or more**
     letters (except `icloud`, one edit from "cloud"), a spelling is within Levenshtein
     distance **1** of the key (**2** for keys of 10 or more letters);
   - **contains**: for keys of 6 or more letters, a spelling contains the key.
   The brand's reported match is its highest kind (lookalike > exact > contains).
5. `fired` if at least one brand matched.

Keys of 5 letters or fewer (`apple`, `chase`, `adobe`, `yahoo`, `paytm`, `fedex`, `dhl`,
`hsbc`) only match exactly or after step 3, so words like `apply`, `chose` and `abode`
do not fire. Steam uses the keys `steampowered` and `steamcommunity`, so `stream` does
not fire. The limits and lists were tuned on the training split only (docs/results.md).

`findBrandMentions(text, site)` returns the brands with a `mentions` entry found as a
whole word (not next to `a-z0-9`) in the lowercased text, whose `official` list does not
hold `site`.

## 10. Risk levels (`scorer.js`, Phase 5)

`scoreRisk(probability, rules)` uses the model probability (or `null` if the model is not
available) and the rule results. A missing rule counts as not fired.

**Model steps** (cut-offs from the Phase 4 out-of-fold analysis in docs/results.md):
`model high` = probability >= **0.908** (about 1% FPR); `model medium` = probability >= **0.729**
(about 5% FPR).

**Strong indicators** (one count each):
- each brand matched by `brand_lookalike`;
- `brand_content` with `password_field`;
- `form_cross_domain` with `password_field`;
- `ip_host` with `password_field`.

**Weak indicators:** `brand_content`, `form_cross_domain` or `ip_host` without
`password_field`; `hidden_iframe`; `many_external_links`.

**Levels:**
- **High Risk** (`high`): at least 1 strong indicator and `model high` or `model medium`, or at least 2 strong indicators.
- **Suspicious** (`suspicious`): at least 1 strong indicator, or `model high`, or `model medium` with at least 1 weak indicator.
- **No significant threat detected** (`low`): otherwise.

The model alone can give Suspicious at most. A password field alone is shown as a
reason line but does not raise the level.

**Reasons:** one fixed line per strong indicator, then one for the model step (if
reached, or if the model is not available), then one per weak indicator, then "This page
asks for a password." if `password_field` fired. The popup and the on-page warning always
add: "This is an automatic estimate, not a guarantee. Check the address before entering
any details." No fixed text uses "safe" or "secure" (checked in `tests/scorer.test.js`).

**On-page warning (`content.js`, `background.js`):** if the page has a password field, at
page load or the first time a password field gets focus, the content script runs the page
rules and sends them to the service worker. The worker computes the model probability
for the URL Chrome reports for that tab (not a URL from the message), runs
`scoreRisk`, and answers. For Suspicious or High Risk the content script shows a banner
(closed shadow root, fixed at the top, up to 3 reasons, the note, a Dismiss button). It
does not block typing. Each page is scored at most once.
