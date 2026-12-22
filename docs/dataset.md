# BrowseShield AI: Phase 3 dataset

The data files are **not committed** (`ml/data/` is in `.gitignore`), because the
source terms do not clearly allow republishing them. This page says where each part
came from and how to rebuild it. All counts below were measured by
`ml/build_dataset.py` on 22 December 2026.

## Sources

| | Phishing (label 1) | Legitimate (label 0): domains | Legitimate (label 0): page URLs |
|---|---|---|---|
| **Source** | OpenPhish Community Phishing Feed, read from its public GitHub copy `github.com/openphish/public_feed` (file `feed.txt` and its full git history) | Tranco list, ID **79Z6X** (top 1 million sites, daily list) | Common Crawl URL index, crawl **CC-MAIN-2026-51** |
| **Data dates** | URLs first listed between 2024-10-12 and 2026-12-22 (12,214 versions of the feed) | List generated 2026-12-21 | Pages captured 2026-12-01 to 2026-12-14 |
| **Downloaded** | 2026-12-22 (git clone, 16 MB) | 2026-12-22 (`tranco-list.eu`, 9.7 MB zip) | 2026-12-22 (`data.commoncrawl.org`: `cluster.idx`, 112.6 MB, plus one index block per domain, streamed and not stored) |
| **License / terms** | The feed's README says: "Non-commercial use only" and "By using the OpenPhish Community Phishing Feed, you agree to our Terms of Use: https://openphish.com/terms.html". The terms page itself could not be opened from the build environment (host not allowed), so it was not read. | The Tranco site asks users to cite: Le Pochat, Van Goethem, Tajalizadehkhoob, Korczyński and Joosen, "Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation", NDSS 2019, https://doi.org/10.14722/ndss.2019.23386. The list is built from Cisco Umbrella (free of charge), Majestic (CC BY 3.0), Farsight, Chrome UX Report (CC BY-SA 4.0) and Cloudflare Radar (CC BY-NC 4.0), as stated on tranco-list.eu. | Common Crawl Terms of Use: https://commoncrawl.org/terms-of-use. That page could not be opened from the build environment (host not allowed), so it was not read. |

Because of the OpenPhish "non-commercial" condition and the CC BY-NC part of Tranco,
treat this dataset as **non-commercial research use only**.

## How the legitimate URLs were chosen

The legitimate class needs real inner pages with paths and queries, not only homepages.

1. 3,000 domains were drawn at random (seed 42) from Tranco ranks 1 to 100,000.
2. For each domain, the Common Crawl index was searched for captures of the domain and
   its subdomains. One index block that covers the domain was chosen at random (up to 3
   tries if a block held only other domains), and only captures with HTTP status 200
   and MIME type `text/html` were kept (`robots.txt` excluded).
3. Up to 3 distinct URLs were drawn at random per domain.

Result: 1,814 of the 3,000 domains had at least one HTML page in the crawl. The other
1,186 had none (for example CDN, API or tracking domains). 0 requests failed.
In total 5,129 legitimate URLs.

**Important consequence (see docs/results.md):** in the final data only 7.7% of
legitimate URLs are homepages, while 57.2% of phishing URLs are. This step therefore
created a homepage shortcut in the opposite direction to the one we tried to avoid.

## Cleaning steps and class counts

Every URL was first put into Chrome's `tab.url` form with `normalize_url`
(docs/features.md section 7), so training features match what the extension sees.

| Stage | Legitimate | Phishing |
|---|---:|---:|
| 1. Collected | 5,129 | 422,091 |
| 2. Valid http(s) after `normalize_url` | 5,129 | 422,091 |
| 3. `normalize_url` agrees with Chromium's `new URL().href` | 5,129 | 422,091 |
| 4. Exact duplicates removed | 5,129 | 422,076 |
| 5. URLs present in both classes removed (0 found) | 5,129 | 422,076 |
| 6. At most 5 URLs per exact host | 5,129 | 362,360 |
| 7. **Balanced by random undersampling** | **5,129** | **5,129** |

Notes on the stages:
- `normalize_url` changed only 152 of the 427,220 collected URLs (for example by
  removing `:443`). The rest were already in normalized form, so the 100% agreement
  with Chromium mostly confirms that the inputs were clean. The normalizer's harder
  cases are covered by the unit tests in `tests/test_features.py`.
- The host cap (stage 6) stops one phishing campaign with thousands of URLs on one
  host from dominating.

**How the classes were balanced:** the legitimate class is the smaller one, so all
5,129 legitimate URLs were kept, and 5,129 phishing URLs were drawn from the 362,360
remaining phishing URLs by simple random sampling without replacement (pandas
`sample`, seed 42). No URLs were duplicated or generated. The 357,231 phishing URLs
not drawn were not used.

## Final dataset

| | Legitimate | Phishing |
|---|---:|---:|
| URLs | 5,129 | 5,129 |
| Distinct sites (`site_domain`) | 1,801 | 2,266 |
| Distinct hosts | 2,473 | 5,115 |
| Share with a path other than `/` | 92.26% | 42.85% |
| Share with a query | 18.97% | 4.85% |
| Median URL length | 63 | 40 |

## Dead entries (PRD Phase 3)

Checking whether each phishing URL is still live would mean visiting thousands of
phishing sites. The build environment blocks this, and it is risky, so it was **not
done**. Only URLs listed by the feed were used, and invalid URLs would have been
dropped by `normalize_url` (none were).

## How to rebuild

From the repo root, with the packages in `ml/requirements.txt`:

```bash
git clone --bare https://github.com/openphish/public_feed.git ml/data/raw/openphish/public_feed.git
git --git-dir ml/data/raw/openphish/public_feed.git update-ref HEAD 6f3b8d68a6534b8939ff1e8636c8e193a18b345c
curl -L -o ml/data/raw/tranco/tranco_79Z6X.csv https://tranco-list.eu/download/79Z6X/1000000
curl -o ml/data/raw/commoncrawl/cluster.idx https://data.commoncrawl.org/cc-index/collections/CC-MAIN-2026-51/indexes/cluster.idx
python ml/build_dataset.py openphish
python ml/build_dataset.py commoncrawl
python ml/build_dataset.py candidates
```

The `build` step needs Chromium's `new URL(url).href` for every URL in
`ml/data/processed/candidates_raw_urls.json`, written as a JSON list to a file given with
`--chrome-json`. This was produced with the headless Chromium in the build
environment and is not part of the repo. Then:

```bash
python ml/build_dataset.py build --chrome-json PATH
python ml/build_dataset.py parity
```

The `update-ref` line pins the OpenPhish history to the commit used here
(`6f3b8d6`, 2026-12-22T00:00:07Z). Without it, newer feed versions add more phishing
URLs and the counts change. The Tranco file from the permanent link above is the same
list (ID 79Z6X) that was used here as the daily zip.
