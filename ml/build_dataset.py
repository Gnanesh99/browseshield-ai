"""Build the Phase 3 URL dataset. See docs/dataset.md.

Run from the repo root, one step at a time:

  python ml/build_dataset.py openphish     # phishing URLs from the OpenPhish feed's git history
  python ml/build_dataset.py commoncrawl   # legitimate URLs with paths (Tranco domains + Common Crawl index)
  python ml/build_dataset.py homepages     # the real homepage capture of each of those domains
  python ml/build_dataset.py candidates    # normalize all URLs (Chrome form)
  python ml/build_dataset.py build --chrome-json PATH   # clean, balance, compute features
  python ml/build_dataset.py parity        # compare Python features with extension/features.js (Node)

Phase 5 demonstration pages (docs/results.md), from the same Common Crawl crawl:

  python ml/build_dataset.py phish-captures  # index lines of OpenPhish URLs captured by the crawl
  python ml/build_dataset.py demo-pages      # fetch the page captures, pick 20 + 20, write ml/data/demo_pages.csv

The captured pages go to ml/data/raw/demo_pages/ and are never committed. Only the list of
URLs and capture ids (ml/data/demo_pages.csv) is committed.

Raw inputs live in ml/data/raw/ and outputs in ml/data/processed/ (both not committed).
Downloaded files are treated as data only: they are parsed, never executed.
"""

import argparse
import bisect
import csv
import hashlib
import io
import json
import pathlib
import random
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

import pandas as pd

ML_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ML_DIR))
import features  # noqa: E402

ROOT = ML_DIR.parent
RAW = ML_DIR / "data" / "raw"
PROCESSED = ML_DIR / "data" / "processed"

OPENPHISH_REPO = RAW / "openphish" / "public_feed.git"
OPENPHISH_CSV = RAW / "openphish" / "openphish_urls.csv"
TRANCO_ZIP = RAW / "tranco" / "top-1m.csv.zip"      # daily list download (used on 2026-12-22)
TRANCO_CSV = RAW / "tranco" / "tranco_79Z6X.csv"     # same list, permanent link
COMMONCRAWL_CSV = RAW / "commoncrawl" / "commoncrawl_urls.csv"
HOMEPAGES_CSV = RAW / "commoncrawl" / "commoncrawl_homepages.csv"
CC_CLUSTER_IDX = RAW / "commoncrawl" / "cluster.idx"
CANDIDATES_CSV = PROCESSED / "candidates.csv"
DATASET_CSV = PROCESSED / "dataset.csv"
STATS_JSON = PROCESSED / "dataset_stats.json"

SEED = 42
CC_INDEX = "CC-MAIN-2026-51"
CC_DOMAINS = 3000          # Tranco domains sampled for legitimate URLs
CC_TOP_N = 100_000         # sampled uniformly from Tranco ranks 1..CC_TOP_N
CC_URLS_PER_DOMAIN = 3
CC_DELAY_SECONDS = 0.2
MAX_URLS_PER_HOST = 20
USER_AGENT = "BrowseShield-dataset-builder/0.1 (student research project)"

# Phase 5 demonstration pages
PHISH_FIRST_SEEN_FROM = "2026-11-01"    # OpenPhish URLs first seen from here ...
PHISH_FIRST_SEEN_TO = "2026-12-15"      # ... to the end of the crawl (captures 2026-12-01 to 12-14)
PHISH_CAPTURES_CSV = RAW / "commoncrawl" / "phish_captures.csv"
DEMO_DIR = RAW / "demo_pages"
DEMO_CSV = ML_DIR / "data" / "demo_pages.csv"   # committed: URLs and capture ids only
DEMO_PER_CLASS = 20
DEMO_LOGIN_PATHS = ["/login", "/signin", "/account/login", "/accounts/login", "/user/login", "/auth/login"]
LOOKUP_THREADS = 8


# ---------------------------------------------------------------------------
# Step 1: OpenPhish feed history -> unique URLs with first-seen time
# ---------------------------------------------------------------------------

def collect_openphish():
    log = subprocess.run(
        ["git", "--git-dir", str(OPENPHISH_REPO), "log", "--reverse", "-p", "--no-color",
         "--format=COMMIT %cI", "--", "feed.txt"],
        check=True, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    first_seen = {}
    when = None
    for line in log.splitlines():
        if line.startswith("COMMIT "):
            when = line[7:]
        elif line.startswith("+") and not line.startswith("+++"):
            url = line[1:].strip()
            if url and url not in first_seen:
                first_seen[url] = when
    with open(OPENPHISH_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["url", "first_seen"])
        for url, seen in first_seen.items():
            w.writerow([url, seen])
    print(f"OpenPhish: {len(first_seen)} unique URLs -> {OPENPHISH_CSV}")


# ---------------------------------------------------------------------------
# Step 2: Tranco domains + Common Crawl index files -> legitimate URLs with paths
# ---------------------------------------------------------------------------

def read_tranco():
    if TRANCO_CSV.exists():
        text = TRANCO_CSV.read_text(encoding="utf-8")
    else:
        with zipfile.ZipFile(TRANCO_ZIP) as z:
            text = z.read("top-1m.csv").decode("utf-8")
    rows = csv.reader(io.StringIO(text))
    return [(int(rank), domain) for rank, domain in rows]


class ClusterIndex:
    """Common Crawl's cluster.idx: the first index key of every compressed block."""

    def __init__(self, path):
        self.keys, self.blocks = [], []
        with open(path, encoding="utf-8") as f:
            for line in f:
                key, cdx_file, offset, length, _ = line.rstrip("\n").split("\t")
                self.keys.append(key)
                self.blocks.append((cdx_file, int(offset), int(length)))

    def blocks_for(self, lo, hi):
        """Ids of the blocks that may hold keys in [lo, hi)."""
        first = max(0, bisect.bisect_right(self.keys, lo) - 1)
        last = max(first, bisect.bisect_left(self.keys, hi) - 1)
        return list(range(first, last + 1))


def surt_range(domain):
    """SURT key range for a domain and all its subdomains: com,example) ... com,example-"""
    surt = ",".join(reversed(features.ascii_lower(domain).split(".")))
    return surt + ")", surt + "-", (surt + ")", surt + ",")


def fetch_block(cdx_file, offset, length):
    url = f"https://data.commoncrawl.org/cc-index/collections/{CC_INDEX}/indexes/{cdx_file}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Range": f"bytes={offset}-{offset + length - 1}"})
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return zlib.decompress(resp.read(), 16 + zlib.MAX_WBITS).decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, zlib.error):
            time.sleep(5 * (attempt + 1))
    return None


def domain_urls(index, domain, rng):
    """Distinct HTML pages (status 200) of domain and its subdomains, from one random block."""
    lo, hi, prefixes = surt_range(domain)
    candidates = index.blocks_for(lo, hi)
    rng.shuffle(candidates)
    for block_id in candidates[:3]:          # a block may hold only other domains' keys
        text = fetch_block(*index.blocks[block_id])
        if text is None:
            return None
        found = {}
        for line in text.splitlines():
            key, timestamp, data = line.split(" ", 2)
            if not key.startswith(prefixes) or key in found:
                continue
            record = json.loads(data)
            if record.get("status") == "200" and record.get("mime") == "text/html" \
                    and not record["url"].lower().endswith("/robots.txt"):
                found[key] = (record["url"], timestamp)
        if found:
            return list(found.values())
        time.sleep(CC_DELAY_SECONDS)
    return []


def collect_commoncrawl(limit=None):
    rng = random.Random(SEED)
    tranco = [row for row in read_tranco() if row[0] <= CC_TOP_N]
    sample = rng.sample(tranco, CC_DOMAINS)[:limit]
    index = ClusterIndex(CC_CLUSTER_IDX)
    out = COMMONCRAWL_CSV if limit is None else COMMONCRAWL_CSV.with_suffix(".test.csv")
    failed = empty = 0
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["domain", "tranco_rank", "url", "timestamp"])
        for i, (rank, domain) in enumerate(sample):
            rows = domain_urls(index, domain, rng)
            if rows is None:
                failed += 1
            elif not rows:
                empty += 1
            for url, timestamp in rng.sample(rows or [], min(CC_URLS_PER_DOMAIN, len(rows or []))):
                w.writerow([domain, rank, url, timestamp])
            if (i + 1) % 250 == 0:
                print(f"  {i + 1}/{len(sample)} domains, {failed} failed, {empty} with no pages", flush=True)
            time.sleep(CC_DELAY_SECONDS)
    print(f"Common Crawl: {len(sample)} domains, {failed} failed, {empty} with no pages -> {out}")


def sampled_domains():
    """The 3,000 Tranco domains used for legitimate URLs (same draw as collect_commoncrawl)."""
    tranco = [row for row in read_tranco() if row[0] <= CC_TOP_N]
    return random.Random(SEED).sample(tranco, CC_DOMAINS)


def homepage_captures(index, domain):
    """Captures (status 200, HTML) of the domain's own homepage, key 'com,example)/'.
    Common Crawl's keys drop a leading 'www.', so this covers example.com and www.example.com."""
    key = ",".join(reversed(features.ascii_lower(domain).split("."))) + ")/"
    found = []
    for block_id in index.blocks_for(key, key + "!"):   # entries are "key timestamp"
        text = fetch_block(*index.blocks[block_id])
        if text is None:
            return None
        for line in text.splitlines():
            k, timestamp, data = line.split(" ", 2)
            if k != key:
                continue
            record = json.loads(data)
            if record.get("status") == "200" and record.get("mime") == "text/html":
                found.append((record["url"], timestamp))
    return found


def collect_homepages(limit=None):
    sample = sampled_domains()[:limit]
    index = ClusterIndex(CC_CLUSTER_IDX)
    rng = random.Random(SEED)
    out = HOMEPAGES_CSV if limit is None else HOMEPAGES_CSV.with_suffix(".test.csv")
    failed = missing = 0
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["domain", "tranco_rank", "url", "timestamp"])
        for i, (rank, domain) in enumerate(sample):
            rows = homepage_captures(index, domain)
            if rows is None:
                failed += 1
            elif not rows:
                missing += 1
            else:
                url, timestamp = rng.choice(sorted(set(rows)))
                w.writerow([domain, rank, url, timestamp])
            if (i + 1) % 250 == 0:
                print(f"  {i + 1}/{len(sample)} domains, {failed} failed, {missing} without a homepage capture", flush=True)
            time.sleep(CC_DELAY_SECONDS)
    print(f"Homepages: {len(sample)} domains, {failed} failed, {missing} without a homepage capture -> {out}")


# ---------------------------------------------------------------------------
# Step 3: normalize every URL into Chrome's tab.url form
# ---------------------------------------------------------------------------

def make_candidates():
    phish = pd.read_csv(OPENPHISH_CSV, dtype=str, keep_default_na=False)
    legit = pd.read_csv(COMMONCRAWL_CSV, dtype=str, keep_default_na=False)
    legit = legit[legit["url"] != ""]
    home = pd.read_csv(HOMEPAGES_CSV, dtype=str, keep_default_na=False)
    frames = [
        pd.DataFrame({"raw_url": phish["url"], "label": 1, "source": "openphish",
                      "date": phish["first_seen"]}),
        pd.DataFrame({"raw_url": legit["url"], "label": 0, "source": "commoncrawl",
                      "date": legit["timestamp"]}),
        pd.DataFrame({"raw_url": home["url"], "label": 0, "source": "commoncrawl_homepage",
                      "date": home["timestamp"]}),
    ]
    df = pd.concat(frames, ignore_index=True)
    df["url"] = [features.normalize_url(u) for u in df["raw_url"]]
    PROCESSED.mkdir(parents=True, exist_ok=True)
    df.to_csv(CANDIDATES_CSV, index=False)
    with open(PROCESSED / "candidates_raw_urls.json", "w", encoding="utf-8") as f:
        json.dump(df["raw_url"].tolist(), f)
    print(f"Candidates: {len(df)} rows, {df['url'].isna().sum()} rejected by normalize_url"
          f" -> {CANDIDATES_CSV}")


# ---------------------------------------------------------------------------
# Step 4: clean, balance and compute features
# ---------------------------------------------------------------------------

def is_bare_domain(url):
    """True if the URL is just a host: path "/" (or empty), no query, no fragment."""
    p = features.parse_url(url)
    return p["path"] in ("", "/") and p["query"] == "" and p["fragment"] == "" \
        and not url.endswith(("?", "#"))


def _counts(df):
    """Rows per class, and the share of bare-domain URLs in each class."""
    out = {}
    for label, name in ((0, "legitimate"), (1, "phishing")):
        g = df[df["label"] == label]
        out[name] = int(len(g))
        bare = g["url"].map(is_bare_domain)
        out[name + "_bare_share"] = round(float(bare.mean()), 4) if len(g) else None
    return out


def _top_hosts(df, label, n=10):
    return df[df["label"] == label]["host"].value_counts().head(n).to_dict()


def build(chrome_json):
    df = pd.read_csv(CANDIDATES_CSV, dtype={"url": str, "raw_url": str}, keep_default_na=False)
    chrome = json.loads(pathlib.Path(chrome_json).read_text(encoding="utf-8"))
    if len(chrome) != len(df):
        raise SystemExit("chrome json does not line up with candidates.csv")
    df["chrome_url"] = [c if c is not None else "" for c in chrome]
    stages = [("1. collected", _counts(df))]
    stats = {}

    df = df[df["url"] != ""]
    stages.append(("2. valid http(s) after normalize_url", _counts(df)))
    mismatch = df["url"] != df["chrome_url"]
    stats["normalizer_vs_chromium"] = {
        "compared": int(len(df)), "agree": int((~mismatch).sum()),
        "disagree": int(mismatch.sum()),
        "examples": df[mismatch][["raw_url", "url", "chrome_url"]].head(10).to_dict("records"),
    }
    df = df[~mismatch]
    stages.append(("3. normalize_url agrees with Chromium", _counts(df)))

    df = df.drop_duplicates(subset=["url", "label"])
    stages.append(("4. exact duplicates removed", _counts(df)))
    both = df.groupby("url")["label"].nunique()
    conflict_urls = set(both[both > 1].index)
    df = df[~df["url"].isin(conflict_urls)]
    stats["urls_in_both_classes"] = len(conflict_urls)
    stages.append(("5. URLs in both classes removed", _counts(df)))

    df = df.assign(host=[features.ascii_lower(features.parse_url(u)["host"]) for u in df["url"]])
    df = df.assign(site_domain=[features.site_domain(h) for h in df["host"]])
    df = (df.sample(frac=1, random_state=SEED)
            .groupby(["label", "host"], group_keys=False).head(MAX_URLS_PER_HOST))
    stages.append((f"6. at most {MAX_URLS_PER_HOST} URLs per host", _counts(df)))
    per_host = df[df["label"] == 1]["host"].value_counts()
    stats["phishing_after_host_cap"] = {
        "hosts": int(len(per_host)), "hosts_at_cap": int((per_host == MAX_URLS_PER_HOST).sum()),
        "top_hosts": per_host.head(10).to_dict()}

    # Balance by random undersampling, separately for bare-domain URLs and URLs
    # with a path, query or fragment. In each group, both classes get the size of
    # the smaller class there (simple random sample, seed 42, no replacement).
    # So both classes end up the same size with the same bare-domain share.
    df = df.assign(bare_domain=df["url"].map(is_bare_domain).astype(int))
    parts = []
    stats["balancing_groups"] = {}
    for bare, group in df.groupby("bare_domain"):
        sizes = group["label"].value_counts()
        n = int(sizes.min())
        stats["balancing_groups"]["bare_domain" if bare else "with_path_query_or_fragment"] = {
            "available_legitimate": int(sizes.get(0, 0)), "available_phishing": int(sizes.get(1, 0)),
            "kept_per_class": n}
        parts += [group[group["label"] == label].sample(n, random_state=SEED) for label in (0, 1)]
    df = pd.concat(parts).sort_values(["label", "url"]).reset_index(drop=True)
    stages.append(("7. balanced by random undersampling within bare / not bare", _counts(df)))
    stats["final_top_hosts"] = {"legitimate": _top_hosts(df, 0), "phishing": _top_hosts(df, 1)}
    stats["counts_by_stage"] = [{"stage": name, **c} for name, c in stages]

    feats = pd.DataFrame([features.extract_url_features(u) for u in df["url"]])
    out = pd.concat([df[["url", "label", "source", "date", "host", "site_domain", "bare_domain"]], feats],
                    axis=1)
    out.to_csv(DATASET_CSV, index=False)

    p = out.assign(has_path=[features.parse_url(u)["path"] not in ("", "/") for u in out["url"]],
                   has_query=[features.parse_url(u)["query"] != "" for u in out["url"]])
    stats["final"] = {
        str(label): {
            "urls": int(len(g)), "site_domains": int(g["site_domain"].nunique()),
            "hosts": int(g["host"].nunique()),
            "share_bare_domain": round(float(g["bare_domain"].mean()), 4),
            "sources": g["source"].value_counts().to_dict(),
            "share_with_path": round(float(g["has_path"].mean()), 4),
            "share_with_query": round(float(g["has_query"].mean()), 4),
            "median_url_length": float(g["url_length"].median()),
            "date_min": str(g["date"].min()), "date_max": str(g["date"].max()),
        } for label, g in p.groupby("label")
    }
    STATS_JSON.write_text(json.dumps(stats, indent=2, default=str), encoding="utf-8")
    print(json.dumps(stats, indent=2, default=str))


# ---------------------------------------------------------------------------
# Step 5: parity with the JavaScript extractor on every dataset URL
# ---------------------------------------------------------------------------

NODE_SCRIPT = r"""
const { extractUrlFeatures } = require(process.argv[1]);
const urls = JSON.parse(require("fs").readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify(urls.map(extractUrlFeatures)));
"""


def parity():
    df = pd.read_csv(DATASET_CSV, dtype={"url": str}, keep_default_na=False)
    urls = df["url"].tolist()
    js = json.loads(subprocess.run(
        ["node", "-e", NODE_SCRIPT, str(ROOT / "extension" / "features.js")],
        input=json.dumps(urls), check=True, capture_output=True, text=True,
        encoding="utf-8").stdout)
    mismatches = [u for u, j in zip(urls, js) if j != features.extract_url_features(u)]
    result = {"urls_compared": len(urls), "mismatches": len(mismatches),
              "examples": mismatches[:10]}
    (PROCESSED / "parity.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    if mismatches:
        raise SystemExit("PARITY FAILED: do not train")


# ---------------------------------------------------------------------------
# Phase 5: demonstration pages (real HTML captures, opened offline)
# ---------------------------------------------------------------------------

def cc_key(url):
    """Common Crawl SURT key of a normalized URL ('www.' dropped, path lowercased)."""
    host, _, path = url.split("://", 1)[1].partition("/")
    host = host.split(":")[0]
    if host.startswith("www."):
        host = host[4:]
    return ",".join(reversed(host.split("."))) + ")/" + path.lower()


def collect_phish_captures():
    """Index lines of OpenPhish URLs (first seen in the crawl window) found in the crawl."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    op = pd.read_csv(OPENPHISH_CSV)
    op = op[(op["first_seen"] >= PHISH_FIRST_SEEN_FROM) & (op["first_seen"] < PHISH_FIRST_SEEN_TO)]
    index = ClusterIndex(CC_CLUSTER_IDX)
    want = {}
    for url, first_seen in zip(op["url"], op["first_seen"]):
        normalized = features.normalize_url(url)
        if normalized:
            want.setdefault(cc_key(normalized), []).append((url, first_seen))
    blocks = {}
    for key in want:
        blocks.setdefault(max(0, bisect.bisect_right(index.keys, key) - 1), []).append(key)
    print(f"{len(op)} OpenPhish URLs, {len(want)} keys, {len(blocks)} index blocks")

    def lookup(block_id):
        text = fetch_block(*index.blocks[block_id])
        if text is None:
            return None
        keys, rows = set(blocks[block_id]), []
        for line in text.splitlines():
            key, timestamp, data = line.split(" ", 2)
            if key in keys:
                rows += [[key, url, first_seen, timestamp, data] for url, first_seen in want[key]]
        return rows

    failed = found = 0
    with open(PHISH_CAPTURES_CSV, "w", newline="", encoding="utf-8") as f, \
            ThreadPoolExecutor(LOOKUP_THREADS) as pool:
        w = csv.writer(f)
        w.writerow(["key", "openphish_url", "first_seen", "timestamp", "record"])
        for future in as_completed([pool.submit(lookup, b) for b in blocks]):
            rows = future.result()
            if rows is None:
                failed += 1
                continue
            w.writerows(rows)
            found += len(rows)
    print(f"{found} index lines, {failed} blocks failed -> {PHISH_CAPTURES_CSV}")


def fetch_warc_body(filename, offset, length):
    """The HTTP response body of one WARC record (Range request, then gunzip)."""
    req = urllib.request.Request(f"https://data.commoncrawl.org/{filename}",
                                 headers={"User-Agent": USER_AGENT,
                                          "Range": f"bytes={offset}-{offset + length - 1}"})
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                record = zlib.decompress(resp.read(), 16 + zlib.MAX_WBITS)
            break
        except (urllib.error.URLError, TimeoutError, zlib.error):
            time.sleep(5 * (attempt + 1))
    else:
        return None, None
    _warc_headers, _, http = record.partition(b"\r\n\r\n")
    http_headers, _, body = http.partition(b"\r\n\r\n")
    content_type = "text/html"
    for line in http_headers.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-type":
            content_type = value.strip().decode("latin-1")
    return body, content_type


PASSWORD_INPUT = re.compile(rb"<input[^>]*\btype\s*=\s*[\"']?password", re.IGNORECASE)


def save_capture(kind, url, timestamp, record):
    """Fetch a capture into DEMO_DIR. Returns a row for demo_pages.csv, or None."""
    capture_id = f"{record['filename']}#{record['offset']}:{record['length']}"
    name = hashlib.sha256(capture_id.encode()).hexdigest()[:16] + ".html"
    path, meta = DEMO_DIR / name, DEMO_DIR / (name + ".json")
    if path.exists() and meta.exists():          # already fetched
        body, content_type = path.read_bytes(), json.loads(meta.read_text())["content_type"]
    else:
        body, content_type = fetch_warc_body(record["filename"], int(record["offset"]), int(record["length"]))
        if body is None:
            return None
        path.write_bytes(body)
        meta.write_text(json.dumps({"content_type": content_type}))
    return {"kind": kind, "url": url, "cc_timestamp": timestamp, "capture_id": capture_id,
            "content_type": content_type, "file": name,
            "has_password_input": int(bool(PASSWORD_INPUT.search(body)))}


def capture_record(index, key, prefix=False):
    """First status-200 HTML capture whose key equals key (or starts with key? if prefix)."""
    for block_id in index.blocks_for(key, key + "~"):
        text = fetch_block(*index.blocks[block_id])
        for line in (text or "").splitlines():
            k, timestamp, data = line.split(" ", 2)
            if k == key or (prefix and k.startswith(key + "?")):
                record = json.loads(data)
                if record.get("status") == "200" and record.get("mime") == "text/html":
                    return timestamp, record
    return None


def make_demo_pages():
    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    rows = []

    # Phishing: captures taken after the URL was first seen, status 200, HTML,
    # with a password input in the captured HTML. 20 drawn with the seed.
    caps = pd.read_csv(PHISH_CAPTURES_CSV, dtype=str)
    candidates = []
    for _, c in caps.iterrows():
        record = json.loads(c["record"])
        captured = pd.Timestamp(c["timestamp"], tz="UTC")
        if record.get("status") == "200" and record.get("mime") == "text/html" \
                and captured >= pd.Timestamp(c["first_seen"]):
            candidates.append((c["openphish_url"], c["timestamp"], record))
    by_url = {}
    for url, timestamp, record in sorted(candidates, key=lambda x: (x[0], x[1])):
        by_url.setdefault(url, (url, timestamp, record))
    print(f"phishing: {len(caps)} index lines, {len(by_url)} URLs captured after first seen (200, HTML)")
    with_password, without_password = [], []
    for url, timestamp, record in sorted(by_url.values(), key=lambda x: x[0]):
        # The page is opened under the URL it was captured at (it can differ from the
        # feed URL in http/https or "www."); the feed URL is kept as openphish_url.
        row = save_capture("phishing", record["url"], timestamp, record)
        if row is None:
            continue
        row["openphish_url"] = url
        (with_password if row["has_password_input"] else without_password).append(row)
    print(f"phishing: {len(with_password)} have a password input in the captured HTML, "
          f"{len(without_password)} do not")
    # Only 5 captures have a password input (fewer than 20; decision recorded in
    # docs/results.md): take all of them, and fill up to 20 with captures without one,
    # drawn with the seed. One capture per host, so one host cannot fill the list.
    seen_hosts = set()

    def first_per_host(rows_in):
        out = []
        for r in rows_in:
            host = features.ascii_lower(features.parse_url(r["url"])["host"])
            if host not in seen_hosts:
                seen_hosts.add(host)
                out.append(r)
        return out
    picked = first_per_host(with_password)
    others = first_per_host(random.Random(SEED).sample(without_password, len(without_password)))
    rows += picked + others[:DEMO_PER_CLASS - len(picked)]

    # Legitimate: walk Tranco by rank, one page per domain. The first 10 domains with a
    # captured login page give a login page (one with a password input preferred); the
    # first 10 other domains with a homepage capture give their homepage.
    index = ClusterIndex(CC_CLUSTER_IDX)
    half = DEMO_PER_CLASS // 2
    logins, homes = [], []
    for rank, domain in read_tranco():
        if len(logins) == half and len(homes) == half:
            break
        chosen = None
        if len(logins) < half:
            found_logins = []
            for path in DEMO_LOGIN_PATHS:
                found = capture_record(index, cc_key(f"https://{domain}{path}"), prefix=True)
                if found:
                    row = save_capture("legitimate_login", found[1]["url"], found[0], found[1])
                    if row:
                        found_logins.append(row)
                        if row["has_password_input"]:
                            break
            if found_logins:
                with_pw = [r for r in found_logins if r["has_password_input"]]
                chosen = (with_pw or found_logins)[0]
                logins.append(chosen)
        if chosen is None and len(homes) < half:
            home = capture_record(index, cc_key(f"https://{domain}/"))
            if home:
                chosen = save_capture("legitimate_homepage", home[1]["url"], home[0], home[1])
                if chosen:
                    homes.append(chosen)
        if chosen:
            chosen["tranco_rank"] = rank
        time.sleep(CC_DELAY_SECONDS)
    legit = logins + homes
    rows += legit
    pd.DataFrame(rows).to_csv(DEMO_CSV, index=False)
    print(f"{len(rows)} demo pages -> {DEMO_CSV}")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=["openphish", "commoncrawl", "homepages", "candidates", "build",
                                         "parity", "phish-captures", "demo-pages"])
    parser.add_argument("--chrome-json", help="Chromium new URL().href for each candidate (build step)")
    args = parser.parse_args()
    if args.step == "openphish":
        collect_openphish()
    elif args.step == "commoncrawl":
        collect_commoncrawl()
    elif args.step == "homepages":
        collect_homepages()
    elif args.step == "candidates":
        make_candidates()
    elif args.step == "build":
        if not args.chrome_json:
            parser.error("build needs --chrome-json")
        build(args.chrome_json)
    elif args.step == "phish-captures":
        collect_phish_captures()
    elif args.step == "demo-pages":
        make_demo_pages()
    else:
        parity()


if __name__ == "__main__":
    main()
