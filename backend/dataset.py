"""Load events and turn them into a feature table, exactly as the live system does."""
import json
import os
import numpy as np
from common import DnsEvent
from features import Tracker
from rules import Rules
from signatures import Signatures
import lab

def load(path=None, synthetic=False):
    if synthetic:
        return lab.synthetic()
    if not os.path.exists(path):
        raise SystemExit(f"{path} not found. Run export.py first, or use --synthetic.")
    with open(path) as f:
        events = [json.loads(line) for line in f if line.strip()]
    return sorted(events, key=lambda e: e["ts"])

def table(events, forged=frozenset(), warmup=(), infer_resolvers=False):
    """Return X, y, findings for every reply in `events`.
    `warmup` is earlier traffic that only fills the history."""
    configured = "" if infer_resolvers else os.getenv("TRUSTED_RESOLVERS", "")
    resolvers = list(filter(None, configured.split(",")))
    if not resolvers:   # assume the servers used in the data are the configured ones
        resolvers = {e["server_ip"] for e in [*warmup, *events]}
    rules, tracker = Rules(resolvers), Tracker()
    signatures = Signatures(os.getenv("BLOCKLIST", "/signatures/blocklist.txt"))
    X, y, found_list = [], [], []
    for i, raw in enumerate([*warmup, *events]):
        e = DnsEvent(**raw)
        found = signatures.check(e) + rules.check(e)
        x = tracker.add(e, trusted_reply=not found)
        if x is not None and i >= len(warmup):
            X.append(x)
            y.append(int(e.event_id in forged))
            found_list.append(found)
    return np.array(X, dtype=np.float32), np.array(y), found_list
