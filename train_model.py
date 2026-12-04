"""Train the optional ML model.

    python scripts/train_model.py path/to/urls.csv

The CSV needs two columns: url,label   (label 1 = phishing, 0 = legitimate).
The train/test split is grouped by domain, so the same website never appears on
both sides. A random split would leak information and inflate the score.
"""
import argparse
import csv
import sys
from pathlib import Path

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import GroupShuffleSplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.detector.extractor import parse_url  # noqa: E402
from app.detector.features import FEATURE_NAMES, url_features  # noqa: E402
from config import Config  # noqa: E402


def load(path):
    features, labels, groups = [], [], []
    with open(path, newline="", encoding="utf-8", errors="replace") as handle:
        for row in csv.DictReader(handle):
            row = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            parsed = parse_url(row.get("url", ""))
            if parsed and row.get("label") in {"0", "1"}:
                features.append(url_features(parsed))
                labels.append(int(row["label"]))
                groups.append(parsed.domain)
    return features, labels, groups


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path")
    parser.add_argument("--out", default=Config.MODEL_PATH)
    args = parser.parse_args()

    x, y, groups = load(args.csv_path)
    if len(set(y)) < 2 or len(set(groups)) < 10:
        sys.exit("Need both labels and at least 10 different domains.")

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train, test = next(splitter.split(x, y, groups))
    if len({y[i] for i in train}) < 2:
        sys.exit("Training split has only one label. Use more data.")

    model = RandomForestClassifier(n_estimators=150, max_depth=18, min_samples_leaf=2,
                                   class_weight="balanced", random_state=42, n_jobs=-1)
    model.fit([x[i] for i in train], [y[i] for i in train])

    truth = [y[i] for i in test]
    predicted = model.predict([x[i] for i in test])
    print(f"Rows: {len(y)}  train: {len(train)}  test: {len(test)}")
    print(classification_report(truth, predicted, labels=[0, 1],
                                target_names=["legitimate", "phishing"], zero_division=0))
    print("Confusion matrix (rows = truth):\n", confusion_matrix(truth, predicted, labels=[0, 1]))
    print("\nMost important features:")
    for name, weight in sorted(zip(FEATURE_NAMES, model.feature_importances_),
                               key=lambda pair: -pair[1])[:6]:
        print(f"  {name:18s} {weight:.3f}")

    model.n_jobs = 1
    joblib.dump(model, args.out)
    print(f"\nSaved to {args.out}. Restart the server to use it.")


if __name__ == "__main__":
    main()
