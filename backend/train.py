"""Train the autoencoder on normal traffic and the Random Forest on the same
traffic with forged replies injected. Uses the first 60% by time."""
import argparse
import json
import os
import joblib
import numpy as np
import torch
from sklearn.ensemble import RandomForestClassifier
import dataset
import lab
import tracking
from models import AutoEncoder

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", default="/datasets/normal.jsonl")
    p.add_argument("--synthetic", action="store_true", help="demo data, not for results")
    p.add_argument("--out", default=os.getenv("MODELS", "/models"))
    p.add_argument("--pretrained", help="autoencoder.pt to fine-tune")
    p.add_argument("--extra-data", help="second dataset for the Random Forest, e.g. CIC")
    p.add_argument("--epochs", type=int, default=60)
    p.add_argument("--device", default="auto", choices=["auto", "cpu", "cuda"])
    p.add_argument("--run-name", default="train")
    args = p.parse_args()
    device = args.device
    if device == "auto":
        device = "cuda" if torch.cuda.is_available() else "cpu"
    print("autoencoder device:", device)
    events = dataset.load(args.data, args.synthetic)
    train = events[:int(len(events) * 0.6)]
    X, _, _ = dataset.table(train)
    if len(X) < 2000:
        raise SystemExit(f"Only {len(X)} training replies; collect more (at least 2000).")
    ae = AutoEncoder.fit(X, epochs=args.epochs, pretrained=args.pretrained, device=device)
    mixed, forged = lab.inject(train, seed=1)
    Xm, y, _ = dataset.table(mixed, forged)
    if args.extra_data:     # a forest cannot be fine-tuned, so train on both
        other, other_forged = lab.inject(dataset.load(args.extra_data), seed=3)
        X2, y2, _ = dataset.table(other, other_forged, infer_resolvers=True)
        Xm, y = np.concatenate([Xm, X2]), np.concatenate([y, y2])
    rf = RandomForestClassifier(n_estimators=100, max_depth=12, min_samples_leaf=2,
                                class_weight="balanced", random_state=42).fit(Xm, y)
    os.makedirs(args.out, exist_ok=True)
    ae.save(os.path.join(args.out, "autoencoder.pt"))
    joblib.dump(rf, os.path.join(args.out, "forest.joblib"))
    with open(os.path.join(args.out, "meta.json"), "w") as f:
        json.dump({"synthetic": args.synthetic, "cutoff": train[-1]["ts"]}, f)
    print(f"Autoencoder: {len(X)} normal replies, threshold {ae.threshold:.4f}")
    print(f"Random Forest: {len(y)} replies, {int(y.sum())} forged")
    tracking.log(args.run_name,
                 {"data": args.data, "pretrained": args.pretrained,
                  "extra_data": args.extra_data, "epochs": args.epochs,
                  "device": device, "synthetic": args.synthetic},
                 {"train_replies": len(X), "threshold": ae.threshold,
                  "mean_error": float(ae.errors(X).mean())},
                 [os.path.join(args.out, "autoencoder.pt"),
                  os.path.join(args.out, "forest.joblib")])
    if args.synthetic:
        print("WARNING: trained on synthetic data. Retrain on your own traffic.")

if __name__ == "__main__":
    main()
