"""Download recent malicious hosts from URLhaus into signatures/blocklist.txt.
Needs a free abuse.ch Auth-Key in URLHAUS_AUTH_KEY."""
import csv
import os
import pathlib
from urllib.parse import urlsplit
import requests

def main():
    key = os.environ["URLHAUS_AUTH_KEY"]
    url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
    res = requests.get(url, timeout=60)
    if res.status_code != 200:     # do not print the URL: it contains the key
        raise SystemExit(f"download failed with HTTP {res.status_code}")
    hosts = set()
    for row in csv.reader(l for l in res.text.splitlines() if not l.startswith("#")):
        host = next((urlsplit(c).hostname for c in row
                     if c.startswith(("http://", "https://"))
                     and "abuse.ch" not in c), None)
        if host:
            hosts.add(host)
    if not hosts:
        raise SystemExit("no hosts found; the file format may have changed")
    out = pathlib.Path(__file__).parents[1] / "signatures" / "blocklist.txt"
    out.write_text("\n".join(sorted(hosts)) + "\n")
    print(f"wrote {len(hosts)} hosts; now run: docker compose restart analyzer")

if __name__ == "__main__":
    main()
