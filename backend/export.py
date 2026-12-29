"""Append the captured events held in Redis to a dataset file (no duplicates).
Run it regularly, and only for periods you believe were clean."""
import json
import os
from common import connect

def main(path="/datasets/normal.jsonl"):
    seen = set()
    if os.path.exists(path):
        with open(path) as f:
            seen = {json.loads(line)["event_id"] for line in f if line.strip()}
    added, last = 0, "-"
    r = connect()
    with open(path, "a") as out:
        while True:
            rows = r.xrange("dns.events", min=last, count=5000)
            if not rows:
                break
            for msg_id, fields in rows:
                if json.loads(fields["data"])["event_id"] not in seen:
                    out.write(fields["data"] + "\n")
                    added += 1
            last = "(" + rows[-1][0]
    print(f"added {added} events, {len(seen) + added} in {path}")

if __name__ == "__main__":
    main()
