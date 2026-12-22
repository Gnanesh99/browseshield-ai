# BrowseShield AI: measured results

Only measured numbers are written here. Each section says when and how they were measured.

## Phase 3: dataset and baseline model (measured 2026-12-22)

**Setup:** the dataset is described in `docs/dataset.md` (5,129 legitimate and 5,129
phishing URLs). The numbers come from `ml/notebooks/train_baseline.ipynb` (committed with
its outputs) and `ml/export_model.py`, run with scikit-learn 1.10.0, pandas 3.0.5,
numpy 2.5.3 and Python 3.13, random seed 42. Label 1 = phishing. Precision, recall and
F1 are for the phishing class. False-positive rate (FPR) = legitimate URLs labeled
phishing ÷ all legitimate URLs.

### Checks before training

| Check | Result |
|---|---|
| `tests/test_features.py` (17 shared fixture URLs, normalizer cases, constants identical to `features.js`) | 44 passed |
| Python vs. JavaScript (`extension/features.js` run in Node) on every dataset URL | 10,258 URLs, **0 mismatches** |
| `normalize_url` vs. Chromium `new URL().href` on every collected URL | 427,220 compared, 427,220 agree (only 152 were changed by normalization; see docs/dataset.md) |

### Train/test split by domain

`GroupShuffleSplit`, 80/20 by `site_domain`. **0** site domains appear in both sets.

| | Train | Test |
|---|---:|---:|
| Legitimate | 4,046 | 1,083 |
| Phishing | 4,536 | 593 |
| Rows | 8,582 | 1,676 |
| Site domains | 3,250 | 813 |

The test set is not balanced (65% legitimate). Splitting by domain moves whole domains,
and a few phishing site domains (shared hosts such as `pages.dev`) hold many URLs. This
lowers precision compared with a balanced test set.

### Choosing the tree depth (training set only)

100 trees. 5-fold `GroupKFold` by `site_domain` on the training set, scored by F1:

| max_depth | CV F1 mean | CV F1 std |
|---|---:|---:|
| 8 | 0.8762 | 0.0341 |
| **12 (chosen)** | **0.8906** | 0.0300 |
| 16 | 0.8897 | 0.0329 |
| None | 0.8885 | 0.0342 |

### Test-set results

| Model | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|
| Rule-only baseline | 0.6438 | 0.4836 | 0.0995 | 0.1650 | 0.0582 |
| **Random Forest, all 18 features** | **0.8669** | **0.7786** | **0.8718** | **0.8226** | **0.1357** |
| Random Forest without `url_length`, `path_length` | 0.8669 | 0.7846 | 0.8600 | 0.8206 | 0.1293 |
| Random Forest with only `url_length`, `path_length` | 0.7959 | 0.6689 | 0.8381 | 0.7440 | 0.2271 |
| Random Forest without `url_length`, `path_length`, `path_depth`, `host_length` | 0.8371 | 0.7210 | 0.8803 | 0.7927 | 0.1865 |

The rule-only baseline was fixed before any data was seen: phishing if `host_is_ip` = 1,
or `has_at_symbol` = 1, or `num_suspicious_keywords` ≥ 1, or `num_subdomains` ≥ 3.
Each Random Forest variant chose its own depth with the same CV (12, 12, 8 and 12).

Confusion matrices (test set, rows = actual, columns = predicted):

| Model | TN (legit → legit) | FP (legit → phishing) | FN (phishing → legit) | TP (phishing → phishing) |
|---|---:|---:|---:|---:|
| Rule-only baseline | 1,020 | 63 | 534 | 59 |
| Random Forest, all 18 features | 936 | 147 | 76 | 517 |
| Without `url_length`, `path_length` | 943 | 140 | 83 | 510 |
| Only `url_length`, `path_length` | 837 | 246 | 96 | 497 |
| Without all four length/path-shape features | 881 | 202 | 71 | 522 |

### Feature importances (Random Forest, all 18 features)

Permutation importance = drop in test-set F1 when one feature is shuffled (10 repeats,
mean ± std). Impurity importance comes from training and adds up to 1.

| Feature | Permutation (F1 drop) | Impurity |
|---|---:|---:|
| `is_https` | 0.0479 ± 0.0042 | 0.0528 |
| `num_digits_host` | 0.0321 ± 0.0032 | 0.0645 |
| `path_length` | 0.0294 ± 0.0037 | 0.2042 |
| `path_depth` | 0.0222 ± 0.0043 | 0.1589 |
| `num_hyphens_host` | 0.0212 ± 0.0037 | 0.0972 |
| `host_length` | 0.0179 ± 0.0068 | 0.1257 |
| `num_subdomains` | 0.0157 ± 0.0032 | 0.0194 |
| `num_hyphens` | 0.0081 ± 0.0041 | 0.0466 |
| `num_query_params` | 0.0076 ± 0.0035 | 0.0322 |
| `num_digits_url` | 0.0069 ± 0.0037 | 0.0319 |
| `num_special_chars` | 0.0063 ± 0.0034 | 0.0303 |
| `url_length` | 0.0061 ± 0.0025 | 0.0924 |
| `num_suspicious_keywords` | 0.0044 ± 0.0015 | 0.0150 |
| `num_dots` | 0.0032 ± 0.0039 | 0.0218 |
| `has_at_symbol` | 0.0002 ± 0.0009 | 0.0060 |
| `host_is_ip` | 0.0000 ± 0.0000 | 0.0000 |
| `has_port` | 0.0000 ± 0.0000 | 0.0006 |
| `has_double_slash_path` | 0.0000 ± 0.0000 | 0.0005 |

### Length shortcut check: what it shows

Median lengths per class (whole dataset):

| | URL length | Path length | Host length |
|---|---:|---:|---:|
| Legitimate | 63 | 30 | 16 |
| Phishing | 40 | 1 | 25 |

- **Removing `url_length` and `path_length` barely changes the results**
  (F1 0.8226 → 0.8206). This does **not** mean length is unimportant: `path_depth` and
  `host_length` carry the same information.
- **Length alone is a strong signal:** with only those two features, F1 is 0.7440.
- **Removing all four length and path-shape features** lowers F1 to 0.7927 and
  raises FPR from 0.1357 to 0.1865.
- **The shortcut goes the opposite way from the one we feared.** In this data,
  phishing URLs are *shorter*: 57.2% of phishing URLs are bare domains (path `/`)
  against 7.7% of legitimate URLs. The model learned "bare domain = phishing".

**Homepage check** (final model, all 18 features):

| Group | URLs | Labeled phishing |
|---|---:|---:|
| Real legitimate test URLs with path `/` (homepages) | 95 | 62.11% (59) |
| Real legitimate test URLs with a longer path | 988 | 8.91% (88) |
| Constructed `https://<domain>/` for Tranco domains whose site is in the legitimate test set (**built by the notebook, not collected**) | 391 | 86.19% (337) |

**In plain words: this baseline model is not usable as it is.** It would flag most
legitimate homepages, which are among the pages people visit most. The cause is the
dataset (very few legitimate homepages), not the model type. Fixing it needs a new
dataset version and is a decision for the next step.

### Export to JSON

`ml/model/model.json`, read back with a pure-Python version of the tree-walking loop
planned for `model.js`, and compared with scikit-learn's `predict_proba` on the 1,676
test URLs:

| | Value |
|---|---|
| File size | 1,626,611 bytes |
| Trees / total nodes | 100 / 86,092 |
| Largest probability difference | 2.2 × 10⁻¹⁶ |
| Labels that differ at threshold 0.5 | 0 |

### Limitations

1. **Homepage bias** (above): the model flags most legitimate homepages.
2. **URL only:** no page content, so phishing on a clean-looking URL is invisible to this model.
3. **One phishing source:** OpenPhish's community feed, Oct 2024 to Dec 2026. Other
   feeds may look different. 34.67% of the phishing URLs sit on just 5 shared hosting
   sites: `pages.dev` 534, `vercel.app` 453, `github.io` 364, `webflow.io` 304,
   `weebly.com` 123.
4. **Legitimate pages come from popular domains only** (Tranco top 100,000), from one
   month of Common Crawl. Small or new legitimate sites are not represented. Some Tranco
   domains are piracy or gambling sites; they were kept as "not phishing".
5. **Different time periods:** phishing URLs span two years, legitimate pages two
   weeks of December 2026.
6. **No dead-entry check:** phishing URLs were not checked for being live (docs/dataset.md).
7. **`is_https` is the most important feature** because the sources differ: 94.35%
   of legitimate URLs use https against 61.92% of phishing URLs. This is a property of
   these two sources and may not hold elsewhere.
8. **The test set has only 1,676 URLs** from 813 site domains, and is 65% legitimate.
   Small changes in the data can move these numbers by a few points (the CV F1 std is
   about 0.03).
9. **Short public-suffix list** (52 entries) for `num_subdomains` and site grouping.
10. **The normalizer was hardly exercised on real data:** only 152 URLs needed changes.
