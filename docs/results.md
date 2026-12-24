# BrowseShield AI: measured results

Only measured numbers are written here. Each section says when and how they were measured.

## Phase 4: model in the extension (measured 2026-12-24)

### Parity: `model.js` vs. scikit-learn

`extension/model.js` walks the 100 trees in `extension/model/model.json` and averages
the leaf probabilities. `tests/model.test.js` (`node --test`) computes features from
each URL with `features.js` and compares the result with scikit-learn's `predict_proba`.
The URLs come from the test set but are used only for this comparison, not to measure
accuracy.

| Check | URLs | Features equal | Largest probability difference | Labels that differ at 0.5 |
|---|---|---|---|---|
| Committed fixture `tests/fixtures/model_parity.json` (25 legitimate, 25 phishing, seed 42) | 50 | 50 / 50 | 3.3 × 10⁻¹⁶ | 0 |
| All exported test URLs (local data only, skipped in a fresh clone) | 2,210 | 2,210 / 2,210 | 3.3 × 10⁻¹⁶ | 0 |

The test tolerance is 1 × 10⁻⁹. The 50 fixture probabilities range from 0.0169 to 0.9974.
The model file was moved from `ml/model/` to `extension/model/` and is byte-for-byte the
Phase 3 file (2,012,810 bytes).

### Inference time in the extension

Measured with the unpacked extension in headless Chromium 158.0.8127.88 (Playwright,
4-core Intel Xeon at 2.30 GHz, Linux cloud VM). The popup was opened 50 times. Each open
reads and parses `model.json` again, as in real use. Times come from `performance.now()`,
which has 0.1 ms resolution in extension pages.

| Step | Median | 95th percentile | Min / max |
|---|---|---|---|
| Load model (fetch from the extension package + JSON parse), per popup open | 24.05 ms | 31.6 ms | 19.1 / 34.4 ms |
| One prediction in the popup (first call after load) | 0.3 ms | 2.0 ms | |

After the model is loaded and the code has warmed up, predicting all 2,210 test URLs in
one loop took 0.013 to 0.016 ms per URL (10 passes). Feature extraction plus prediction
for the 2,210 URLs took 52.7 ms in total (about 0.024 ms per URL).
These numbers are for this VM. A Windows PC will differ. Its values appear in the
popup and in the popup's console ("BrowseShield AI model load took … ms").

**Measured by the user in Chrome on Windows (2026-12-24):** one popup open per site,
values as shown in the popup. Sites are written as the user reported them.

| Site | Model load | Prediction | Phishing probability (raw) |
|---|---|---|---|
| google.com | 47.7 ms | 0.30 ms | 0.114 |
| anits.org | 55.2 ms | 0.90 ms | 0.078 |
| glassdoor.co.in | 36.4 ms | 1.40 ms | 0.355 |
| gorlegnanesh.in | 42.7 ms | 0.40 ms | 0.152 |
| codoilio.com/login | 57.9 ms | 0.50 ms | 0.184 |

A web page could not fetch `chrome-extension://<id>/model/model.json` ("Failed to fetch"),
because the file is not in `web_accessible_resources`.

### Threshold analysis (validation data only, test set not scored)

`ml/notebooks/threshold_analysis.ipynb`. A URL is labeled phishing when
`probability >= cut-off`. Two sets of probabilities, each from a model that did not see
the URL's domain:

- **Validation split:** shipped settings (100 trees, max_depth 12, seed 42) trained on
  the training split only (3,514 legitimate, 3,475 phishing), scored on the validation
  split (1,230 legitimate, 1,571 phishing). The shipped model itself was trained on
  train + validation, so its own validation scores would be in-sample.
- **Out-of-fold (OOF):** grouped 5-fold cross-validation over train + validation
  (4,744 legitimate, 5,046 phishing), grouped by `site_domain`, max_depth 12. Fold sizes
  2,393 / 1,955 / 1,732 / 1,589 / 2,121.

The notebook rebuilds the Phase 3 split and checks that its test rows equal
`test_set.csv`, then drops them without scoring. It also reproduces the Phase 3
validation F1 for depth 12 (0.8475).

| Cut-off | Validation FPR (FP / 1,230) | Validation recall | OOF FPR (FP / 4,744) | OOF recall |
|---|---|---|---|---|
| 0.05 | 74.31% (914) | 99.30% | 75.25% (3,570) | 99.68% |
| 0.10 | 63.58% (782) | 98.28% | 61.42% (2,914) | 98.99% |
| 0.15 | 53.90% (663) | 97.20% | 51.10% (2,424) | 97.96% |
| 0.20 | 42.03% (517) | 95.23% | 40.60% (1,926) | 96.41% |
| 0.25 | 35.61% (438) | 93.63% | 33.96% (1,611) | 95.05% |
| 0.30 | 28.78% (354) | 91.98% | 28.48% (1,351) | 93.08% |
| 0.35 | 23.98% (295) | 90.01% | 24.07% (1,142) | 91.42% |
| 0.40 | 21.06% (259) | 87.84% | 20.78% (986) | 89.46% |
| 0.45 | 17.97% (221) | 85.42% | 17.92% (850) | 86.96% |
| 0.50 | 14.55% (179) | 81.92% | 15.43% (732) | 83.91% |
| 0.55 | 11.63% (143) | 77.91% | 12.35% (586) | 79.65% |
| 0.60 | 8.94% (110) | 73.52% | 9.80% (465) | 75.39% |
| 0.65 | 6.50% (80) | 68.36% | 7.78% (369) | 71.15% |
| 0.70 | 4.55% (56) | 61.74% | 5.71% (271) | 66.53% |
| 0.75 | 3.01% (37) | 55.06% | 4.43% (210) | 60.48% |
| 0.80 | 1.95% (24) | 48.38% | 3.16% (150) | 54.06% |
| 0.85 | 0.89% (11) | 39.27% | 2.13% (101) | 45.72% |
| 0.90 | 0.41% (5) | 29.60% | 1.22% (58) | 36.27% |
| 0.95 | 0.24% (3) | 16.61% | 0.40% (19) | 24.95% |

Lowest cut-off with FPR at or below the target (every distinct probability tried):

| Target FPR | Source | Cut-off | False positives it rests on | FPR | Recall |
|---|---|---|---|---|---|
| 1% | Validation split | 0.8442 | 12 of 1,230 | 0.98% | 40.42% (635 / 1,571) |
| 1% | OOF, 5 folds | 0.9080 | 47 of 4,744 | 0.99% | 34.34% (1,733 / 5,046) |
| 5% | Validation split | 0.6810 | 61 of 1,230 | 4.96% | 64.54% (1,014 / 1,571) |
| 5% | OOF, 5 folds | 0.7293 | 237 of 4,744 | 5.00% | 63.34% (3,196 / 5,046) |

What this says:
- The model alone cannot reach a low false-positive rate without losing most of its
  recall: at about 1% FPR it finds 34% to 40% of phishing URLs; at about 5%, 63% to 65%.
- The two sources disagree on the 1% cut-off (0.844 vs. 0.908). The validation figure
  rests on only 12 false positives, so one legitimate URL more or less moves it. The OOF
  figure rests on 47 and covers 3.9 times as many legitimate URLs, so it is the steadier
  of the two. Neither has been checked on the test set.
- The max_depth (12) was chosen on the validation split in Phase 3, and that split is
  also part of both analyses here, so both may be slightly optimistic.
- These cut-offs are for the model score alone. Phase 5 combines it with page rules.

### Extra check: model without `is_https` (validation data only)

Trained on the training split only; max_depth chosen by validation F1 from
{8, 12, 16, None} for both models (both chose 12). Validation F1 by depth: all 18
features 0.8417 / 0.8475 / 0.8465 / 0.8430; without `is_https` 0.8321 / 0.8384 / 0.8336 /
0.8252. (Depth None gives 0.8430 here vs. 0.8428 in Phase 3 because this notebook labels
a probability of exactly 0.5 as phishing; scikit-learn's `predict` labels it legitimate.)

| Validation, cut-off 0.5 | All 18 features | Without `is_https` |
|---|---|---|
| Precision | 0.8779 | 0.8737 |
| Recall | 0.8192 | 0.8059 |
| F1 | 0.8475 | 0.8384 |
| FPR | 14.55% (179) | 14.88% (183) |
| FPR, legitimate homepages | 13.33% | 12.08% |
| FPR, legitimate inner pages | 14.85% | 15.56% |
| Recall, phishing bare domain | 75.65% | 74.09% |
| Recall, phishing with path | 82.80% | 81.49% |

| Lowest cut-off for target FPR | All 18: cut-off, recall | Without `is_https`: cut-off, recall |
|---|---|---|
| 1%, validation (12 FP of 1,230) | 0.8442, 40.42% | 0.8833, 27.05% |
| 1%, OOF (47 FP of 4,744) | 0.9080, 34.34% | 0.9108, 32.32% |
| 5%, validation (61 FP of 1,230) | 0.6810, 64.54% | 0.6781, 64.86% |
| 5%, OOF (237 FP of 4,744) | 0.7293, 63.34% | 0.7372, 61.47% |

What this says: removing `is_https` lowers validation F1 by 0.009 and recall by 1.3
points at cut-off 0.5. At 5% FPR, recall is 0.3 points higher on the validation split
and 1.9 points lower out-of-fold. At 1% FPR the validation split shows a large drop
(40.42% to 27.05%), but OOF shows only 2 points (34.34% to 32.32%); with 12 false
positives behind the validation figure, the OOF figure is more trustworthy. So the model
does not depend on `is_https` as much as the Phase 3 importance ranking suggested;
other features carry most of the same signal. **The shipped model is unchanged** (all
18 features).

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

`ml/model/model.json` (the final all-features model; moved to `extension/model/model.json` in Phase 4), read back with a pure-Python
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
