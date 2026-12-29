"""Steps 1 and 2, plus feature extraction."""
import json
import os
from common import DnsEvent, connect, consume
from features import Tracker
from rules import Rules
from signatures import Signatures

def main():
    r = connect()
    rules = Rules(filter(None, os.getenv("TRUSTED_RESOLVERS", "").split(",")))
    signatures = Signatures(os.getenv("BLOCKLIST", "/signatures/blocklist.txt"))
    tracker = Tracker()
    print(f"signatures: {len(signatures.domains)} domains, {len(signatures.ips)} addresses")
    for raw in consume(r, "dns.events", "analyzer"):
        e = DnsEvent.model_validate_json(raw)
        found = signatures.check(e) + rules.check(e)
        x = tracker.add(e, trusted_reply=not found)
        item = {"event": e.model_dump(), "findings": found}
        if found:                       # alert at once, without waiting for ML
            r.xadd("dns.findings", {"data": json.dumps(item)}, maxlen=10000)
        if x is not None:
            r.xadd("dns.replies", {"data": json.dumps(item | {"features": x})},
                   maxlen=10000)

if __name__ == "__main__":
    main()
