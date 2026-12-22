"""Build the Phase 3 URL dataset. See docs/dataset.md.

Run from the repo root, one step at a time:

  python ml/build_dataset.py openphish     # phishing URLs from the OpenPhish feed's git history
  python ml/build_dataset.py commoncrawl   # legitimate URLs with paths (Tranco domains + Common Crawl index)
  python ml/build_dataset.py candidates    # normalize all URLs (Chrome form)
  python ml/build_dataset.py build --chrome-json PATH   # clean, balance, compute features
  python ml/build_dataset.py parity        # compare Python features with extension/features.js (Node)

Raw inputs live in ml/data/raw/ and outputs in ml/data/processed/ (both not committed).
Downloaded files are treated as data only: they are parsed, never executed.
"""

import argparse
import bisect
import csv
import io
import json
import pathlib
import random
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
MAX_URLS_PER_HOST = 5
USER_AGENT = "BrowseShield-dataset-builder/0.1 (student research project)"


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
    tranco = [row for row in read_tranco() if row[0] <= CC_TOP_N]
    rng = random.Random(SEED)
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


# ---------------------------------------------------------------------------
# Step 3: normalize every URL into Chrome's tab.url form
# ---------------------------------------------------------------------------

def make_candidates():
    phish = pd.read_csv(OPENPHISH_CSV, dtype=str, keep_default_na=False)
    legit = pd.read_csv(COMMONCRAWL_CSV, dtype=str, keep_default_na=False)
    legit = legit[legit["url"] != ""]
    frames = [
        pd.DataFrame({"raw_url": phish["url"], "label": 1, "source": "openphish",
                      "date": phish["first_seen"]}),
        pd.DataFrame({"raw_url": legit["url"], "label": 0, "source": "commoncrawl",
                      "date": legit["timestamp"]}),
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

def _counts(df):
    """Rows per class as {"legitimate": n, "phishing": n}."""
    c = df["label"].value_counts()
    return {"legitimate": int(c.get(0, 0)), "phishing": int(c.get(1, 0))}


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

    # Balance: keep every row of the smaller class and a simple random sample
    # (seed 42, without replacement) of the same size from the larger class.
    n = int(df["label"].value_counts().min())
    df = pd.concat([df[df["label"] == label].sample(n, random_state=SEED) for label in (0, 1)])
    df = df.sort_values(["label", "url"]).reset_index(drop=True)
    stages.append(("7. balanced by random undersampling", _counts(df)))
    stats["counts_by_stage"] = [{"stage": name, **c} for name, c in stages]

    feats = pd.DataFrame([features.extract_url_features(u) for u in df["url"]])
    out = pd.concat([df[["url", "label", "source", "date", "host", "site_domain"]], feats], axis=1)
    out.to_csv(DATASET_CSV, index=False)

    p = out.assign(has_path=[features.parse_url(u)["path"] not in ("", "/") for u in out["url"]],
                   has_query=[features.parse_url(u)["query"] != "" for u in out["url"]])
    stats["final"] = {
        str(label): {
            "urls": int(len(g)), "site_domains": int(g["site_domain"].nunique()),
            "hosts": int(g["host"].nunique()),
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


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=["openphish", "commoncrawl", "candidates", "build", "parity"])
    parser.add_argument("--chrome-json", help="Chromium new URL().href for each candidate (build step)")
    args = parser.parse_args()
    if args.step == "openphish":
        collect_openphish()
    elif args.step == "commoncrawl":
        collect_commoncrawl()
    elif args.step == "candidates":
        make_candidates()
    elif args.step == "build":
        if not args.chrome_json:
            parser.error("build needs --chrome-json")
        build(args.chrome_json)
    else:
        parity()


if __name__ == "__main__":
    main()
