"""Send synthetic traffic with forged replies to the running API, so you can try
the dashboard without Npcap. This adds fake events: do not export them as normal."""
import os
import pathlib
import sys
import time
sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "backend"))
import requests
import lab

def main():
    resolver = os.getenv("TRUSTED_RESOLVERS", "").split(",")[0] or "192.168.1.1"
    events, forged = lab.inject(lab.synthetic(n=200, seed=int(time.time()), resolver=resolver,
                                              start=time.time() - 120), rate=0.08)
    for i in range(0, len(events), 500):
        requests.post("http://127.0.0.1:8000/events", json=events[i:i + 500],
                      headers={"X-API-Token": os.environ["API_TOKEN"]},
                      timeout=10).raise_for_status()
    print(f"sent {len(events)} events, {len(forged)} of them forged")

if __name__ == "__main__":
    main()
