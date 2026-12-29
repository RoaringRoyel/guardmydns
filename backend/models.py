"""Step 3 (autoencoder), step 4 (Random Forest), their explanations,
and how all four steps combine into one severity."""
import os
import joblib
import numpy as np
import torch
from torch import nn
from features import NAMES

def network(n=len(NAMES)):
    return nn.Sequential(nn.Linear(n, 8), nn.ReLU(), nn.Linear(8, 4), nn.ReLU(),
                         nn.Linear(4, 8), nn.ReLU(), nn.Linear(8, n))

class AutoEncoder:
    def __init__(self, net, mean, std, threshold):
        self.net, self.mean, self.std, self.threshold = net.eval(), mean, std, threshold

    def _scale(self, X, device="cpu"):
        z = (np.asarray(X, dtype=np.float32) - self.mean) / self.std
        return torch.from_numpy(np.clip(z, -10, 10).astype(np.float32)).to(device)

    def feature_errors(self, X):
        z = self._scale(X)
        with torch.no_grad():
            return ((self.net(z) - z) ** 2).numpy()

    def errors(self, X):
        return self.feature_errors(X).mean(axis=1)

    @classmethod
    def fit(cls, X, epochs=60, seed=42, pretrained=None, device="cpu"):
        """X must be normal traffic in time order. The last 20% sets the threshold.
        `pretrained` is a saved autoencoder whose weights are the starting point;
        scaling and threshold always come from X."""
        torch.manual_seed(seed)
        X = np.asarray(X, dtype=np.float32)
        cut = int(len(X) * 0.8)
        mean, std = X[:cut].mean(axis=0), X[:cut].std(axis=0)
        std[std < 1e-3] = 1.0
        net = cls.load(pretrained).net if pretrained else network()
        model = cls(net, mean, std, 0.0)
        data = model._scale(X[:cut], device)
        model.net.to(device).train()
        optimiser = torch.optim.Adam(model.net.parameters(), lr=1e-3 if pretrained else 3e-3)
        for _ in range(epochs):
            for batch in data[torch.randperm(len(data))].split(128):
                optimiser.zero_grad()
                nn.functional.mse_loss(model.net(batch), batch).backward()
                optimiser.step()
        model.net.to("cpu").eval()   # scoring and saving use the CPU
        model.threshold = float(np.quantile(model.errors(X[cut:]), 0.99))
        return model

    def save(self, path):
        torch.save({"net": self.net.state_dict(), "mean": torch.from_numpy(self.mean),
                    "std": torch.from_numpy(self.std), "threshold": self.threshold}, path)

    @classmethod
    def load(cls, path):
        d = torch.load(path, map_location="cpu", weights_only=True)
        net = network()
        net.load_state_dict(d["net"])
        return cls(net, d["mean"].numpy(), d["std"].numpy(), d["threshold"])

    def explain(self, x, top=3):
        err = self.feature_errors([x])[0]
        share = err / max(err.sum(), 1e-12)
        return [{"feature": NAMES[i], "value": round(float(x[i]), 3),
                 "share": round(float(share[i]), 3)} for i in np.argsort(-share)[:top]]

def explain_forest(explainer, x, top=3):
    values = np.asarray(explainer.shap_values(np.asarray([x])))
    values = values[0, :, 1] if values.ndim == 3 else values[1][0]
    order = np.argsort(-np.abs(values))[:top]
    return [{"feature": NAMES[i], "value": round(float(x[i]), 3),
             "effect": round(float(values[i]), 3)} for i in order]

class Scorer:
    def __init__(self, folder):
        ae, rf = os.path.join(folder, "autoencoder.pt"), os.path.join(folder, "forest.joblib")
        self.ae = AutoEncoder.load(ae) if os.path.exists(ae) else None
        self.rf, self.explainer = None, None
        if os.path.exists(rf):
            import shap
            self.rf = joblib.load(rf)   # load only files that you trained yourself
            self.explainer = shap.TreeExplainer(self.rf)

    @property
    def loaded(self):
        return self.ae is not None or self.rf is not None

    def score(self, x, findings):
        """Return the verdict for one reply, or None if there is nothing to report."""
        ratio = prob = None
        if self.ae:
            ratio = float(self.ae.errors([x])[0] / max(self.ae.threshold, 1e-12))
        if self.rf:
            prob = float(self.rf.predict_proba([x])[0, 1])
        flagged = (ratio is not None and ratio > 1) or (prob is not None and prob >= 0.5)
        severity = decide(findings, flagged, self.loaded)
        if severity is None:
            return None
        explanation = {}
        if self.ae:
            explanation["autoencoder"] = self.ae.explain(x)
        if self.rf:
            explanation["random_forest"] = explain_forest(self.explainer, x)
        return {"severity": severity, "ae_score": ratio, "rf_score": prob,
                "explanation": explanation}

def decide(findings, model_flag, models_loaded):
    """High: signature or strong rule. Medium: weaker rule and a model agrees
    (or no model is trained yet). Low: weaker rule alone, or only a model."""
    if any(f["severity"] == "high" for f in findings):
        return "high"
    if findings:
        return "medium" if model_flag or not models_loaded else "low"
    return "low" if model_flag else None
