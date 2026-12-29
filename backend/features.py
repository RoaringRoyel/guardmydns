"""Turn replies into numbers. Live scoring and training both use this class,
so the models see the same features in both places."""
import math
from collections import Counter

NAMES = ["name_length", "label_count", "name_entropy", "is_aaaa", "rcode",
         "answer_count", "ttl_min", "ttl_max", "reply_delay", "reply_number",
         "ttl_change", "new_ip_share"]
WINDOW, LIMIT = 10.0, 20000

def entropy(s):
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) if n else 0.0

class Tracker:
    def __init__(self):
        self.queries = {}  # key -> [time, replies seen]
        self.ips = {}      # domain -> addresses seen before
        self.ttls = {}     # (domain, type) -> last log TTL

    def add(self, e, trusted_reply=True):
        """Return the feature list for a reply, or None for a query.
        trusted_reply=False keeps a flagged reply out of the domain history."""
        name = e.qname.lower()
        key = (e.client_ip, e.client_port, e.server_ip, e.txid, name, e.qtype)
        for k in [k for k, v in self.queries.items() if e.ts - v[0] > WINDOW]:
            del self.queries[k]
        if not e.is_response:
            self.queries.setdefault(key, [e.ts, 0])
            return None
        state = self.queries.get(key)
        delay, number = 0.0, 1
        if state:
            state[1] += 1
            delay, number = max(0.0, e.ts - state[0]), state[1]
        ttls = e.ttls or [0]
        low, high = math.log1p(min(ttls)), math.log1p(max(ttls))
        previous = self.ttls.get((name, e.qtype))
        change = abs(low - previous) if previous is not None and e.ttls else 0.0
        addresses = {a for a in e.answers if ":" in a or a.replace(".", "").isdigit()}
        known = self.ips.get(name)
        new = len(addresses - known) / len(addresses) if known and addresses else 0.0
        if trusted_reply and e.ttls:
            self.ttls[(name, e.qtype)] = low
            self.ips.setdefault(name, set()).update(addresses)
            for table in (self.ttls, self.ips):
                while len(table) > LIMIT:
                    del table[next(iter(table))]
        return [len(name), name.count("."), entropy(name), float(e.qtype == 28),
                e.rcode, len(e.answers), low, high, math.log1p(delay * 1000),
                number, change, new]
