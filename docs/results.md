# BrowseShield AI: measured results

Only measured numbers are written here. Each section says when and how they were measured.

## Phase 3: dataset and baseline model, version 2 (measured 2026-12-22)

**Setup:** dataset version 2 (`docs/dataset.md`): 6,000 legitimate and 6,000 phishing
URLs, with the same bare-domain share (19.38%) in both classes. The numbers come from
`ml/notebooks/train_baseline.ipynb` (committed with its outputs) and
`ml/export_model.py`, run with scikit-learn 1.10.0, pandas 3.0.5, numpy 2.5.3 and
Python 3.13, random seed 42.

Label 1 = phishing. Precision, recall and F1 are for the phishing class. False-positive
rate (FPR) = legitimate URLs labeled phishing ÷ all legitimate URLs. "Homepage" or
"bare domain" = path `/`, no query, no fragment. The decision threshold is 0.5 and was
not tuned.

### Checks before training

| Check | Result |
|---|---|
| `tests/test_features.py` (17 shared fixture URLs, normalizer cases, constants identical to `features.js`) | 44 passed |
| Python vs. JavaScript (`extension/features.js` run in Node) on every dataset URL | 12,000 URLs, **0 mismatches** |
| `normalize_url` vs. Chromium `new URL().href` on every collected URL | 428,175 compared, 428,175 agree |

### Protocol: train / validation / test by domain

Two `GroupShuffleSplit`s by `site_domain` (20% test, then 25% of the rest as validation).
**0** site domains are shared between any two sets.

| | Train | Validation | Test |
|---|---:|---:|---:|
| Legitimate | 3,514 | 1,230 | 1,256 |
| Phishing | 3,475 | 1,571 | 954 |
| Site domains | 2,841 | 948 | 948 |
| Bare-domain share, legitimate | 19.29% | 19.51% | 19.51% |
| Bare-domain share, phishing | 19.19% | 12.29% | 31.76% |

Splitting by domain moves whole site domains, so the shares are not equal in every
split. The test set has a higher bare-domain share among phishing URLs (31.76%) than
the dataset as a whole.

1. **Choices on validation only.** For each feature set, 100 trees were trained on
   the training set with max_depth 8, 12, 16 or no limit and scored by F1 on the
   validation set. The best depth was kept.
2. **Final models** were trained on train + validation with the chosen depths.
3. **The test set was used once**, in one notebook cell, after all choices were fixed.

Validation F1 (training set → validation set):

| Feature set | depth 8 | depth 12 | depth 16 | no limit | Chosen |
|---|---:|---:|---:|---:|---:|
| All 18 features | 0.8417 | **0.8475** | 0.8465 | 0.8428 | 12 |
| Without `url_length`, `path_length` | 0.8229 | 0.8553 | **0.8560** | 0.8369 | 16 |
| Only `url_length`, `path_length` | **0.7183** | 0.6915 | 0.6848 | 0.6884 | 8 |
| Without `url_length`, `path_length`, `path_depth`, `host_length` | 0.7775 | **0.7803** | 0.7753 | 0.7679 | 12 |

### Test-set results (2,210 URLs: 1,256 legitimate, 954 phishing)

| Model | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|
| Rule-only baseline | 0.6172 | 0.7328 | 0.1782 | 0.2867 | 0.0494 |
| **Random Forest, all 18 features** | **0.8561** | **0.8362** | **0.8291** | **0.8326** | **0.1234** |
| Random Forest without `url_length`, `path_length` | 0.8520 | 0.8209 | 0.8407 | 0.8307 | 0.1393 |
| Random Forest with only `url_length`, `path_length` | 0.7253 | 0.6651 | 0.7327 | 0.6973 | 0.2803 |
| Random Forest without `url_length`, `path_length`, `path_depth`, `host_length` | 0.8213 | 0.8061 | 0.7715 | 0.7884 | 0.1409 |

The rule-only baseline was fixed before any data was seen: phishing if `host_is_ip` = 1,
or `has_at_symbol` = 1, or `num_suspicious_keywords` ≥ 1, or `num_subdomains` ≥ 3.

### Homepages vs. inner pages (test set)

Test groups: 245 legitimate homepages, 1,011 legitimate inner pages, 303 bare-domain
phishing URLs, 651 phishing URLs with a path, query or fragment.

| Model | FPR on legitimate homepages | FPR on legitimate inner pages | Recall on bare-domain phishing | Recall on phishing with a path |
|---|---:|---:|---:|---:|
| Rule-only baseline | 1.22% (3/245) | 5.84% (59/1,011) | 13.53% (41/303) | 19.82% (129/651) |
| **Random Forest, all 18 features** | **12.65% (31/245)** | **12.27% (124/1,011)** | **80.53% (244/303)** | **84.02% (547/651)** |
| Without `url_length`, `path_length` | 12.24% (30/245) | 14.34% (145/1,011) | 78.55% (238/303) | 86.64% (564/651) |
| Only `url_length`, `path_length` | 15.92% (39/245) | 30.96% (313/1,011) | 76.90% (233/303) | 71.58% (466/651) |
| Without all four length/path-shape features | 19.59% (48/245) | 12.76% (129/1,011) | 85.48% (259/303) | 73.27% (477/651) |

**Constructed homepages** (`https://<domain>/` for the 377 sampled Tranco domains whose
site is in the test set; **built by the notebook, not collected**): the final model
labels 5.57% (21 of 377) as phishing.

Confusion matrices (test set):

| Model | TN (legit → legit) | FP (legit → phishing) | FN (phishing → legit) | TP (phishing → phishing) |
|---|---:|---:|---:|---:|
| Rule-only baseline | 1,194 | 62 | 784 | 170 |
| Random Forest, all 18 features | 1,101 | 155 | 163 | 791 |
| Without `url_length`, `path_length` | 1,081 | 175 | 152 | 802 |
| Only `url_length`, `path_length` | 904 | 352 | 255 | 699 |
| Without all four length/path-shape features | 1,079 | 177 | 218 | 736 |

### Feature importances (final model, all 18 features)

Permutation importance = drop in test-set F1 when one feature is shuffled (10 repeats,
mean ± std). Impurity importance comes from training and adds up to 1.

| Feature | Permutation (F1 drop) | Impurity |
|---|---:|---:|
| `is_https` | 0.0566 ± 0.0051 | 0.0725 |
| `host_length` | 0.0365 ± 0.0049 | 0.1656 |
| `num_hyphens` | 0.0292 ± 0.0027 | 0.0728 |
| `num_digits_host` | 0.0284 ± 0.0048 | 0.0955 |
| `num_hyphens_host` | 0.0283 ± 0.0046 | 0.1182 |
| `num_subdomains` | 0.0266 ± 0.0040 | 0.0338 |
| `path_depth` | 0.0196 ± 0.0048 | 0.0854 |
| `num_dots` | 0.0103 ± 0.0022 | 0.0315 |
| `num_digits_url` | 0.0098 ± 0.0029 | 0.0499 |
| `num_suspicious_keywords` | 0.0071 ± 0.0020 | 0.0137 |
| `num_query_params` | 0.0042 ± 0.0021 | 0.0231 |
| `has_at_symbol` | 0.0034 ± 0.0007 | 0.0054 |
| `num_special_chars` | 0.0014 ± 0.0027 | 0.0273 |
| `path_length` | 0.0008 ± 0.0058 | 0.1120 |
| `host_is_ip` | 0.0000 ± 0.0000 | 0.0000 |
| `has_port` | −0.0000 ± 0.0001 | 0.0008 |
| `has_double_slash_path` | −0.0000 ± 0.0001 | 0.0005 |
| `url_length` | −0.0003 ± 0.0052 | 0.0920 |

### What the numbers say

Median lengths per class (whole dataset): legitimate URL 57, path 25, host 16;
phishing URL 45, path 11, host 22.

- **The homepage bias from version 1 is largely gone on this test set.** The FPR on
  legitimate homepages fell from 62.11% to 12.65%, about the same as on inner pages
  (12.27%). Constructed homepages: from 86.19% to 5.57%. Recall is similar for
  bare-domain phishing (80.53%) and phishing with a path (84.02%).
- **Length:** removing `url_length` and `path_length` changes test F1 only from 0.8326
  to 0.8307, and their permutation importance is about zero. Length alone still
  carries signal (F1 0.6973), but the full model no longer depends on it. Removing
  all four length and path-shape features lowers F1 to 0.7884, and raises the
  homepage FPR to 19.59%. In other words, path shape now helps the model tell
  homepages apart rather than hurting them.
- **The model is still not good enough to warn users on its own.** An FPR of 12.34%
  means about 1 in 8 legitimate pages would be flagged. The FPR on homepages (12.65%)
  and inner pages (12.27%) is about the same, so this is a general false-positive
  problem, not a homepage problem.
- **It now relies on host features and https.** `is_https` is the most important
  feature, and the host features (`host_length`, hyphens and digits in the host,
  subdomains) follow. These reflect differences between the two sources (94.62% of
  legitimate URLs use https against 69.13% of phishing URLs) and may not hold on real
  browsing. This is a remaining bias of the dataset.
- The rule-only baseline flags few legitimate pages (FPR 4.94%), but finds only
  17.82% of phishing URLs.

### Export to JSON

`ml/model/model.json` (the final all-features model), read back with a pure-Python
version of the tree-walking loop planned for `model.js`, and compared with
scikit-learn's `predict_proba` on the 2,210 test URLs:

| | Value |
|---|---|
| File size | 2,012,810 bytes |
| Trees / total nodes | 100 / 105,044 |
| Largest probability difference | 3.3 × 10⁻¹⁶ |
| Labels that differ at threshold 0.5 | 0 |

### Limitations

1. **False positives:** an FPR of 12.34% is too high for warnings on its own. Phase 5
   combines the model with page rules and sets thresholds; this number should guide
   that.
2. **Source differences the model can learn:** https use (94.62% vs. 69.13%) and host
   shape differ between Tranco/Common Crawl and OpenPhish. The model leans on them.
3. **The test set does not have the same bare-domain share for both classes**
   (19.51% of legitimate, 31.76% of phishing) because splitting by domain moves whole
   domains. The homepage and inner-page numbers are reported separately for this reason.
4. **Small groups:** 245 legitimate homepages and 303 bare-domain phishing URLs in the
   test set. One URL in the homepage group is 0.41 percentage points.
5. **URL only:** no page content, so phishing on a clean-looking URL is invisible to this model.
6. **One phishing source:** OpenPhish's community feed, Oct 2024 to Dec 2026. 31.77% of
   phishing URLs are on 5 shared hosting sites (`github.io`, `vercel.app`, `pages.dev`,
   `webflow.io`, `r2.dev`).
7. **Legitimate pages come from popular domains only** (Tranco top 100,000), from two
   weeks of one Common Crawl crawl. Small or new legitimate sites are not represented.
   Some Tranco domains are piracy or gambling sites; they were kept as "not phishing".
   Only 955 of 3,000 domains had a homepage captured with status 200.
8. **Different time periods:** phishing URLs span two years, legitimate pages two weeks.
9. **No dead-entry check** (docs/dataset.md).
10. **Short public-suffix list** (52 entries) for `num_subdomains` and site grouping.
11. **The normalizer was hardly exercised on real data:** few inputs needed changes.

## Phase 3, version 1 (superseded, measured 2026-12-22)

Kept for the record. Dataset version 1 had 5,129 URLs per class, almost no legitimate
homepages (7.7% bare-domain URLs against 57.2% for phishing), and a 5-URL host cap. It
used an 80/20 split by domain with 5-fold grouped CV on the training set. Test set:
1,676 URLs.

| Model | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|
| Rule-only baseline | 0.6438 | 0.4836 | 0.0995 | 0.1650 | 0.0582 |
| Random Forest, all 18 features | 0.8669 | 0.7786 | 0.8718 | 0.8226 | 0.1357 |
| Without `url_length`, `path_length` | 0.8669 | 0.7846 | 0.8600 | 0.8206 | 0.1293 |
| Only `url_length`, `path_length` | 0.7959 | 0.6689 | 0.8381 | 0.7440 | 0.2271 |
| Without all four length/path-shape features | 0.8371 | 0.7210 | 0.8803 | 0.7927 | 0.1865 |

The version 1 model labeled 62.11% (59/95) of real legitimate test homepages and
86.19% (337/391) of constructed homepages as phishing, against 8.91% (88/988) of
legitimate inner pages. That is why version 2 was built.
