"""Export the trained Random Forest to JSON that a short JavaScript function can read.

Run from the repo root after the notebook:  python ml/export_model.py

Format of extension/model/model.json:
  feature_names  list of the 18 features, in the order the model expects
  trees          list of trees; each tree has parallel arrays indexed by node id:
                   left[i], right[i]  child node ids (-1 for a leaf)
                   feature[i]         index into feature_names (-1 for a leaf)
                   threshold[i]       go left if x[feature[i]] <= threshold[i]
                   p[i]               probability of phishing at a leaf (0 for inner nodes)
Prediction: walk every tree from node 0 to a leaf, then average p over the trees.
The script checks this against scikit-learn's predict_proba on the test set.
"""

import json
import pathlib
import sys

import joblib
import numpy as np
import pandas as pd

ML_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ML_DIR))
import features  # noqa: E402

PROCESSED = ML_DIR / "data" / "processed"
REPO = ML_DIR.parent
OUT = REPO / "extension" / "model" / "model.json"
PARITY_FIXTURE = REPO / "tests" / "fixtures" / "model_parity.json"
PARITY_PER_CLASS = 25
SEED = 42


def export_tree(estimator):
    t = estimator.tree_
    leaf = t.children_left == -1
    totals = t.value[:, 0, :].sum(axis=1)
    p_phish = np.where(leaf, t.value[:, 0, 1] / totals, 0.0)
    return {
        "left": t.children_left.tolist(),
        "right": t.children_right.tolist(),
        "feature": np.where(leaf, -1, t.feature).tolist(),
        "threshold": np.where(leaf, 0.0, t.threshold).tolist(),
        "p": p_phish.tolist(),
    }


def predict_from_json(model, x):
    """Pure-Python version of the loop in extension/model.js."""
    total = 0.0
    for tree in model["trees"]:
        node = 0
        while tree["left"][node] != -1:
            if x[tree["feature"][node]] <= tree["threshold"][node]:
                node = tree["left"][node]
            else:
                node = tree["right"][node]
        total += tree["p"][node]
    return total / len(model["trees"])


def main():
    # joblib uses pickle, which can run code. This file is written by our own notebook
    # on this machine (ml/data/processed/, never downloaded), so loading it is safe.
    rf = joblib.load(PROCESSED / "rf_model.joblib")
    assert list(rf.classes_) == [0, 1]
    assert list(rf.feature_names_in_) == features.FEATURE_NAMES
    model = {
        "format_version": 1,
        "description": "BrowseShield AI Random Forest (Phase 3). p = probability of phishing.",
        "feature_names": features.FEATURE_NAMES,
        "n_trees": len(rf.estimators_),
        "max_depth": rf.max_depth,
        "trees": [export_tree(e) for e in rf.estimators_],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(model, separators=(",", ":")), encoding="utf-8")

    loaded = json.loads(OUT.read_text(encoding="utf-8"))
    test = pd.read_csv(PROCESSED / "test_set.csv", keep_default_na=False)
    X = test[features.FEATURE_NAMES]
    sk = rf.predict_proba(X)[:, 1]
    ours = np.array([predict_from_json(loaded, row) for row in X.to_numpy().tolist()])
    diff = float(np.max(np.abs(sk - ours)))
    labels_differ = int(np.sum((sk >= 0.5) != (ours >= 0.5)))
    report = {"file": str(OUT.relative_to(REPO)), "bytes": OUT.stat().st_size,
              "n_trees": model["n_trees"], "total_nodes": sum(len(t["left"]) for t in model["trees"]),
              "test_urls_checked": len(X), "max_abs_probability_diff": diff,
              "labels_that_differ_at_0.5": labels_differ}
    (PROCESSED / "export_check.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    if diff > 1e-9 or labels_differ:
        raise SystemExit("EXPORT CHECK FAILED")
    write_parity_fixture(test, sk)
    full = [{"url": u, "sklearn_probability": float(v)} for u, v in zip(test["url"], sk)]
    (PROCESSED / "model_parity_full.json").write_text(
        json.dumps({"urls": len(full), "cases": full}), encoding="utf-8")


def write_parity_fixture(test, sk):
    """50 test URLs (25 per class) with their features and scikit-learn's probability.

    Committed, so tests/model.test.js can check model.js without the gitignored data.
    These URLs are used only to compare JavaScript with Python, not to measure accuracy.
    """
    test = test.assign(sklearn_probability=sk)
    sample = pd.concat([test[test["label"] == label].sample(PARITY_PER_CLASS, random_state=SEED)
                        for label in (0, 1)])
    cases = [{"url": row["url"], "label": int(row["label"]),
              "features": {f: int(row[f]) for f in features.FEATURE_NAMES},
              "sklearn_probability": float(row["sklearn_probability"])}
             for _, row in sample.iterrows()]
    fixture = {"description": "Phase 4 parity cases: scikit-learn predict_proba on 50 test URLs.",
               "model_file": str(OUT.relative_to(REPO)), "cases": cases}
    PARITY_FIXTURE.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} parity cases to {PARITY_FIXTURE.relative_to(REPO)}")


if __name__ == "__main__":
    main()
