"""Compare the steps on traffic the models have not seen (after the training cutoff)."""
import argparse
import json
import os
import numpy as np
from sklearn.ensemble import IsolationForest
import dataset
import lab
import tracking
from models import AutoEncoder, Scorer

RESULTS = {}

def report(name, flagged, y):
    tp = int((flagged & (y == 1)).sum())
    fp = int((flagged & (y == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / max(int(y.sum()), 1)
    key = name.strip().replace("+", "plus").replace(",", "").replace("(", "").replace(")", "")
    RESULTS[f"{len(RESULTS) // 3} {key} precision"] = precision
    RESULTS[f"{len(RESULTS) // 3} {key} recall"] = recall
    RESULTS[f"{len(RESULTS) // 3} {key} false rate"] = fp / max(int((y == 0).sum()), 1)
    print(f"{name:34}{precision:>10.3f}{recall:>10.3f}{fp / max(int((y == 0).sum()), 1):>12.4f}")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", default="/datasets/normal.jsonl")
    p.add_argument("--synthetic", action="store_true")
    p.add_argument("--models", default=os.getenv("MODELS", "/models"))
    p.add_argument("--run-name", default="evaluate")
    args = p.parse_args()
    with open(os.path.join(args.models, "meta.json")) as f:
        meta = json.load(f)
    if meta["synthetic"] != args.synthetic:
        raise SystemExit("Models and data differ: one is synthetic and one is not.")
    events = dataset.load(args.data, args.synthetic)
    train = [e for e in events if e["ts"] <= meta["cutoff"]]
    test = [e for e in events if e["ts"] > meta["cutoff"]]
    mixed, forged = lab.inject(test, seed=2)
    X, y, found = dataset.table(mixed, forged, warmup=train)
    scorer = Scorer(args.models)
    Xtrain, _, _ = dataset.table(train)

    sig_rules = np.array([bool(f) for f in found])
    ae = scorer.ae.errors(X) > scorer.ae.threshold
    rf = scorer.rf.predict_proba(X)[:, 1] >= 0.5
    cut = int(len(Xtrain) * 0.8)
    iso = IsolationForest(n_estimators=200, random_state=42).fit(Xtrain[:cut])
    limit = np.quantile(-iso.score_samples(Xtrain[cut:]), 0.99)
    iso_flag = -iso.score_samples(X) > limit
    high = np.array([any(x["severity"] == "high" for x in f) for f in found])
    popup = high | (sig_rules & (ae | rf))

    print(f"Test replies: {len(y)}, forged: {int(y.sum())}"
          + ("   (SYNTHETIC DATA)" if args.synthetic else ""))
    print(f"{'':34}{'precision':>10}{'recall':>10}{'false rate':>12}")
    print("Any alert, including low:")
    report("  signatures + rules", sig_rules, y)
    report("  + autoencoder", sig_rules | ae, y)
    report("  + autoencoder + random forest", sig_rules | ae | rf, y)
    print("Pop-up alerts (high and medium):")
    report("  rules only, no models", sig_rules, y)
    report("  full system", popup, y)
    print("Models on their own:")
    report("  autoencoder", ae, y)
    report("  isolation forest (baseline)", iso_flag, y)
    report("  random forest", rf, y)
    tracking.log(args.run_name, {"data": args.data, "models": args.models,
                                 "synthetic": args.synthetic}, RESULTS)

if __name__ == "__main__":
    main()
