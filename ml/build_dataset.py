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

import pandas as pd

ML_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ML_DIR))
import features  # noqa: E402

ROOT = ML_DIR.parent
RAW = ML_DIR / "data" / "raw"
PROCESSED = ML_DIR / "data" / "processed"

OPENPHISH_REPO = RAW / "openphish" / "public_feed.git"
OPENPHISH_CSV = RAW / "openphish" / "openphish_urls.csv"
TRANCO_ZIP = RAW / "tranco" / "top-1m.csv.zip"
COMMONCRAWL_CSV = RAW / "commoncrawl" / "commoncrawl_urls.csv"
CANDIDATES_CSV = PROCESSED / "candidates.csv"
DATASET_CSV = PROCESSED / "dataset.csv"
STATS_JSON = PROCESSED / "dataset_stats.json"

SEED = 42
CC_INDEX = "CC-MAIN-2026-51"
CC_DOMAINS = 3000          # Tranco domains sampled for legitimate URLs
CC_TOP_N = 100_000         # sampled uniformly from Tranco ranks 1..CC_TOP_N
CC_URLS_PER_DOMAIN = 3
CC_DELAY_SECONDS = 1.0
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
# Step 2: Tranco domains + Common Crawl index -> legitimate URLs with paths
# ---------------------------------------------------------------------------

def read_tranco():
    with zipfile.ZipFile(TRANCO_ZIP) as z:
        text = z.read("top-1m.csv").decode("utf-8")
    rows = csv.reader(io.StringIO(text))
    return [(int(rank), domain) for rank, domain in rows]


def _cdx_get(extra_params, filters=True):
    base = [("output", "json")]
    if filters:
        base += [("filter", "status:200"), ("filter", "mime:text/html")]
    params = urllib.parse.urlencode(base + extra_params)
    req = urllib.request.Request(f"https://index.commoncrawl.org/{CC_INDEX}-index?{params}",
                                 headers={"User-Agent": USER_AGENT})
    for attempt in range(8):
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                return resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return ""          # no captures
            if e.code in (429, 500, 502, 503, 504):
                time.sleep(min(60, 10 * (attempt + 1)))
                continue
            raise
        except (urllib.error.URLError, TimeoutError):
            time.sleep(min(60, 10 * (attempt + 1)))
    return None                    # gave up


def cdx_query(domain, rng):
    """Distinct captured URLs for domain and its subdomains, from one random index page."""
    base = [("url", domain), ("matchType", "domain")]
    # The page count is wrong (0) when filters are added, so ask without them.
    info = _cdx_get(base + [("showNumPages", "true")], filters=False)
    if info is None:
        return None
    if info == "":
        return []
    pages = max(1, int(json.loads(info)["pages"]))
    time.sleep(CC_DELAY_SECONDS)
    page = rng.randrange(pages)
    text = _cdx_get(base + [("page", str(page)), ("collapse", "urlkey"), ("fl", "url,timestamp")])
    if text is None:
        return None
    return [json.loads(line) for line in text.splitlines() if line]


def collect_commoncrawl():
    tranco = [row for row in read_tranco() if row[0] <= CC_TOP_N]
    rng = random.Random(SEED)
    sample = rng.sample(tranco, CC_DOMAINS)
    COMMONCRAWL_CSV.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if COMMONCRAWL_CSV.exists():   # resume after an interruption
        done = set(pd.read_csv(COMMONCRAWL_CSV)["domain"].unique())
    new_file = not COMMONCRAWL_CSV.exists()
    with open(COMMONCRAWL_CSV, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["domain", "tranco_rank", "url", "timestamp"])
        failed = 0
        for i, (rank, domain) in enumerate(sample):
            if domain in done:
                continue
            rows = cdx_query(domain, rng)
            if rows is None:
                failed += 1
                w.writerow([domain, rank, "", ""])   # marks the domain as tried
            else:
                rows = [r for r in rows if not r["url"].lower().endswith("/robots.txt")]
                picked = rng.sample(rows, min(CC_URLS_PER_DOMAIN, len(rows)))
                for r in picked:
                    w.writerow([domain, rank, r["url"], r["timestamp"]])
                if not picked:
                    w.writerow([domain, rank, "", ""])
            f.flush()
            if (i + 1) % 100 == 0:
                print(f"  {i + 1}/{len(sample)} domains, {failed} failed", flush=True)
            time.sleep(CC_DELAY_SECONDS)
    print(f"Common Crawl: done -> {COMMONCRAWL_CSV}")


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

def build(chrome_json):
    df = pd.read_csv(CANDIDATES_CSV, dtype={"url": str, "raw_url": str}, keep_default_na=False)
    chrome = json.loads(pathlib.Path(chrome_json).read_text(encoding="utf-8"))
    if len(chrome) != len(df):
        raise SystemExit("chrome json does not line up with candidates.csv")
    df["chrome_url"] = [c if c is not None else "" for c in chrome]
    stats = {"raw": df.groupby("label").size().to_dict()}

    rejected = df["url"] == ""
    stats["rejected_by_normalizer"] = df[rejected].groupby("label").size().to_dict()
    df = df[~rejected]
    mismatch = df["url"] != df["chrome_url"]
    stats["normalizer_vs_chromium"] = {
        "compared": int(len(df)), "agree": int((~mismatch).sum()),
        "disagree": int(mismatch.sum()),
        "examples": df[mismatch][["raw_url", "url", "chrome_url"]].head(10).to_dict("records"),
    }
    df = df[~mismatch]

    before = len(df)
    df = df.drop_duplicates(subset=["url", "label"])
    stats["duplicates_removed"] = before - len(df)
    both = df.groupby("url")["label"].nunique()
    conflict_urls = set(both[both > 1].index)
    df = df[~df["url"].isin(conflict_urls)]
    stats["urls_in_both_classes_removed"] = len(conflict_urls)

    df = df.assign(host=[features.ascii_lower(features.parse_url(u)["host"]) for u in df["url"]])
    df = df.assign(site_domain=[features.site_domain(h) for h in df["host"]])
    before = df.groupby("label").size().to_dict()
    df = (df.sample(frac=1, random_state=SEED)
            .groupby(["label", "host"], group_keys=False).head(MAX_URLS_PER_HOST))
    stats["after_host_cap"] = df.groupby("label").size().to_dict()
    stats["before_host_cap"] = before

    n = int(df.groupby("label").size().min())
    df = df.groupby("label", group_keys=False).apply(lambda g: g.sample(n, random_state=SEED))
    df = df.sort_values(["label", "url"]).reset_index(drop=True)
    stats["final_per_class"] = n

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
