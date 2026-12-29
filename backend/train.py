"""Train the autoencoder on normal traffic and the Random Forest on the same
traffic with forged replies injected. Uses the first 60% by time."""
import argparse
import json
import os
import joblib
from sklearn.ensemble import RandomForestClassifier
import dataset
import lab
from models import AutoEncoder

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", default="/datasets/normal.jsonl")
    p.add_argument("--synthetic", action="store_true", help="demo data, not for results")
    p.add_argument("--out", default=os.getenv("MODELS", "/models"))
    args = p.parse_args()
    events = dataset.load(args.data, args.synthetic)
    train = events[:int(len(events) * 0.6)]
    X, _, _ = dataset.table(train)
    if len(X) < 2000:
        raise SystemExit(f"Only {len(X)} training replies; collect more (at least 2000).")
    ae = AutoEncoder.fit(X)
    mixed, forged = lab.inject(train, seed=1)
    Xm, y, _ = dataset.table(mixed, forged)
    rf = RandomForestClassifier(n_estimators=100, max_depth=12, min_samples_leaf=2,
                                class_weight="balanced", random_state=42).fit(Xm, y)
    os.makedirs(args.out, exist_ok=True)
    ae.save(os.path.join(args.out, "autoencoder.pt"))
    joblib.dump(rf, os.path.join(args.out, "forest.joblib"))
    with open(os.path.join(args.out, "meta.json"), "w") as f:
        json.dump({"synthetic": args.synthetic, "cutoff": train[-1]["ts"]}, f)
    print(f"Autoencoder: {len(X)} normal replies, threshold {ae.threshold:.4f}")
    print(f"Random Forest: {len(y)} replies, {int(y.sum())} forged")
    if args.synthetic:
        print("WARNING: trained on synthetic data. Retrain on your own traffic.")

if __name__ == "__main__":
    main()
