# BrowseShield AI: Phase 3 dataset (version 2)

The data files are **not committed** (`ml/data/` is in `.gitignore`), because the
source terms do not clearly allow republishing them. This page says where each part
came from and how to rebuild it. All counts below were measured by
`ml/build_dataset.py` on 22 December 2026.

**Version 2** fixes a homepage bias found in version 1. Version 1 had almost no
legitimate homepages: 7.7% of legitimate URLs were bare domains against 57.2% of
phishing URLs, and the model flagged 62% of real legitimate homepages. Version 2 adds
each sampled domain's real homepage capture, caps phishing at 20 URLs per host, and
balances the bare-domain share between the classes. See `docs/results.md` for both versions.

## Sources

| | Phishing (label 1) | Legitimate (label 0): domains | Legitimate (label 0): page URLs |
|---|---|---|---|
| **Source** | OpenPhish Community Phishing Feed, read from its public GitHub copy `github.com/openphish/public_feed` (file `feed.txt` and its full git history) | Tranco list, ID **79Z6X** (top 1 million sites) | Common Crawl URL index, crawl **CC-MAIN-2026-51** |
| **Data dates** | URLs first listed between 2024-10-12 and 2026-12-22 (12,214 versions of the feed; last commit `6f3b8d6`, 2026-12-22T00:00:07Z) | List generated 2026-12-21 | Pages captured 2026-12-01 to 2026-12-14 |
| **Downloaded** | 2026-12-22 (git clone, 16 MB) | 2026-12-22 (`tranco-list.eu`, 9.7 MB zip) | 2026-12-22 (`data.commoncrawl.org`: `cluster.idx`, 112.6 MB, plus index blocks per domain, streamed and not stored) |
| **License / terms** | The feed's README says: "Non-commercial use only" and "By using the OpenPhish Community Phishing Feed, you agree to our Terms of Use: https://openphish.com/terms.html". The terms page itself could not be opened from the build environment (host not allowed), so it was not read. | The Tranco site asks users to cite: Le Pochat, Van Goethem, Tajalizadehkhoob, Korczyński and Joosen, "Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation", NDSS 2019, https://doi.org/10.14722/ndss.2019.23386. The list is built from Cisco Umbrella (free of charge), Majestic (CC BY 3.0), Farsight, Chrome UX Report (CC BY-SA 4.0) and Cloudflare Radar (CC BY-NC 4.0), as stated on tranco-list.eu. | Common Crawl Terms of Use: https://commoncrawl.org/terms-of-use. That page could not be opened from the build environment (host not allowed), so it was not read. |

Because of the OpenPhish "non-commercial" condition and the CC BY-NC part of Tranco,
treat this dataset as **non-commercial research use only**.

## How the legitimate URLs were chosen

1. 3,000 domains were drawn at random (seed 42) from Tranco ranks 1 to 100,000.
2. **Inner pages:** for each domain, one Common Crawl index block covering the domain
   and its subdomains was chosen at random (up to 3 tries if a block held only other
   domains). Captures with HTTP status 200 and MIME type `text/html` were kept
   (`robots.txt` excluded), and up to 3 distinct URLs were drawn at random.
   Result: 1,814 domains had pages, 1,186 had none, 0 requests failed, 5,129 URLs.
3. **Homepages (new in version 2):** for each of the same 3,000 domains, the index
   was searched for the domain's own homepage key (for example `com,example)/`, which
   covers `example.com/` and `www.example.com/`). Captures with status 200 and
   `text/html` were kept, and one was drawn at random per domain. Result: 955
   domains had such a capture, 2,045 did not (often the homepage was captured only
   as a redirect), 0 requests failed, 955 URLs.

"Bare domain" below means a URL whose path is `/` with no query and no fragment, for
example `https://www.example.com/`.

## Cleaning steps and class counts

Every URL was first put into Chrome's `tab.url` form with `normalize_url`
(docs/features.md section 7), so training features match what the extension sees.

| Stage | Legitimate | Bare-domain share | Phishing | Bare-domain share |
|---|---:|---:|---:|---:|
| 1. Collected | 6,084 | 20.50% | 422,091 | 48.27% |
| 2. Valid http(s) after `normalize_url` | 6,084 | 20.50% | 422,091 | 48.27% |
| 3. `normalize_url` agrees with Chromium | 6,084 | 20.50% | 422,091 | 48.27% |
| 4. Exact duplicates removed | 6,000 | 19.38% | 422,076 | 48.27% |
| 5. URLs present in both classes removed (0 found) | 6,000 | 19.38% | 422,076 | 48.27% |
| 6. **At most 20 URLs per exact host** | 6,000 | 19.38% | 379,489 | 53.67% |
| 7. **Balanced** (see below) | **6,000** | **19.38%** | **6,000** | **19.38%** |

Notes:
- Stage 4 removed 84 legitimate duplicates: homepages that the inner-page sample
  had already picked. 871 of the final legitimate URLs come from the homepage step.
- `normalize_url` agreed with Chromium's `new URL().href` on all 428,175 URLs, but
  it changed only a small number of them (152 of the 427,220 version-1 URLs; most
  inputs were already in normalized form). Its harder cases are covered by the unit
  tests in `tests/test_features.py`.

### Host cap (stage 6)

At most 20 URLs were kept per exact host, chosen at random (seed 42), before
balancing. After the cap the phishing pool had 291,309 hosts, and 596 of them were
at the cap of 20. The 10 largest phishing hosts after the cap all have 20 URLs:
`www.roblox.com.mu`, `mail.8724319-coinbase.com`, `www.roblox.et`, `roblox.com.ge`,
`auth.properties`, `mijndomein-renewal.honoringtheirmemory.com`, `www.tinyurl.com`,
`sso-auth.com`, `steamcommunity.rip`, `s4w.in`.
No legitimate host has more than 20 URLs, so the cap did not change the legitimate class.

### How the classes were balanced (stage 7)

Random undersampling, done **separately** for bare-domain URLs and for URLs with a
path, query or fragment. In each group, both classes get the size of the smaller
class in that group, by simple random sampling without replacement (pandas `sample`,
seed 42):

| Group | Available legitimate | Available phishing | Kept per class |
|---|---:|---:|---:|
| Bare domain | 1,163 | 203,660 | 1,163 |
| With path, query or fragment | 4,837 | 175,829 | 4,837 |

So every legitimate URL was kept, and 6,000 phishing URLs were drawn so that both
classes have exactly the same bare-domain share (19.38%). The bare-domain status is
therefore no longer a label shortcut in this data. No URLs were duplicated or
generated, and the 373,489 phishing URLs not drawn were not used.

## Final dataset

| | Legitimate | Phishing |
|---|---:|---:|
| URLs | 6,000 | 6,000 |
| Bare-domain share | 19.38% | 19.38% |
| Share with a path other than `/` | 78.87% | 78.33% |
| Share with a query | 16.22% | 8.40% |
| Median URL length | 57 | 45 |
| Share using https | 94.62% | 69.13% |
| Distinct sites (`site_domain`) | 1,802 | 2,946 |
| Distinct hosts | 2,667 | 5,839 |
| Largest host | 4 URLs (several hosts) | 4 URLs (`revista-ideides.com`) |

The largest phishing site domains are shared hosting services: `github.io` 680,
`vercel.app` 555, `pages.dev` 407, `webflow.io` 133, `r2.dev` 131 (31.77% of
phishing URLs together). The train/test split groups by site domain, so each of these
falls entirely into one split.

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
python ml/build_dataset.py homepages
python ml/build_dataset.py candidates
```

The data was rebuilt this way on 24 December 2026 for the final test, with the same counts and the same model. Common Crawl
answered some requests with "403 Request blocked" when they came too fast. **Both Common Crawl steps must end with
"0 failed"**: one failed request changes the random draws after it. For that rebuild, the two steps ran with a
longer pause, more retries and a cache, and took about 70 minutes.

The `update-ref` line pins the OpenPhish history to the commit used here. The Tranco
file from the permanent link is the same list (ID 79Z6X, checked: all 1,000,000 rows
identical) that was used here as the daily zip.

The `build` step needs Chromium's `new URL(url).href` for every URL in
`ml/data/processed/candidates_raw_urls.json`, written as a JSON list to a file given with
`--chrome-json`. This was produced with the headless Chromium in the build
environment and is not part of the repo. Then:

```bash
python ml/build_dataset.py build --chrome-json PATH
python ml/build_dataset.py parity
```

## Phase 5 demonstration pages

`ml/data/demo_pages.csv` (committed) lists 40 pages used only for the Phase 5
demonstration in docs/results.md: 20 phishing and 20 legitimate, each with its Common
Crawl CC-MAIN-2026-51 capture id (`WARC file#offset:length`) and capture time. The pages
are fetched into `ml/data/raw/demo_pages/` and are **not committed**.

- Phishing: OpenPhish URLs first seen 2026-11-01 to 2026-12-14, captured by the crawl
  after that time (status 200, HTML). All 5 with a password input in the captured HTML,
  plus 15 others drawn with seed 42, one per host.
- Legitimate: by Tranco rank, the first 10 domains with a captured login page
  (`/login`, `/signin`, `/account/login`, `/accounts/login`, `/user/login`, `/auth/login`)
  and the next 10 with a homepage capture.

Rebuild: `python ml/build_dataset.py phish-captures` then `python ml/build_dataset.py demo-pages`.
These pages are not part of the training, validation or test data.
