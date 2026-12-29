"""Steps 3 and 4 on every reply."""
import json
import os
from common import connect, consume
from models import Scorer

def main():
    scorer = Scorer(os.getenv("MODELS", "/models"))
    print(f"autoencoder: {bool(scorer.ae)}, random forest: {bool(scorer.rf)}")
    r = connect()
    for raw in consume(r, "dns.replies", "ml"):
        if not scorer.loaded:
            continue                    # untrained: rules and signatures still work
        item = json.loads(raw)
        verdict = scorer.score(item.pop("features"), item["findings"])
        if verdict:
            r.xadd("dns.verdicts", {"data": json.dumps(item | verdict)}, maxlen=10000)

if __name__ == "__main__":
    main()
