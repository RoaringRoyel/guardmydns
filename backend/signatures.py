"""Step 1: match domains and returned IPs against a blocklist file."""
import ipaddress
import os

class Signatures:
    def __init__(self, path):
        self.domains, self.ips = set(), set()
        if not os.path.exists(path):
            return
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.split("#")[0].split()
                if not parts:
                    continue
                item = parts[-1].lower().rstrip(".")   # also reads hosts-file lines
                try:
                    self.ips.add(str(ipaddress.ip_address(item)))
                except ValueError:
                    self.domains.add(item)

    def check(self, e) -> list[dict]:
        def hit(detail):
            return {"rule": "signature", "severity": "high", "detail": detail}
        if not e.is_response:                  # domain: checked once, on the query
            labels = e.qname.lower().split(".")
            for i in range(len(labels) - 1):   # the domain and its parents
                name = ".".join(labels[i:])
                if name in self.domains:
                    return [hit(f"blocklisted domain {name}")]
            return []
        return [hit(f"blocklisted address {a}") for a in e.answers if a in self.ips]
