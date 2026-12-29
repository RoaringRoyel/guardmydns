import ipaddress
from common import DnsEvent

WINDOW = 10.0          # seconds a query is remembered
LOCAL_SUFFIXES = (".local", ".lan", ".home.arpa", ".internal")

class Rules:
    def __init__(self, trusted_resolvers):
        self.trusted = set(trusted_resolvers)
        self.pending = {}   # key -> [query time, first answer set or None]

    def check(self, e: DnsEvent) -> list[dict]:
        for k in [k for k, v in self.pending.items() if e.ts - v[0] > WINDOW]:
            del self.pending[k]
        key = (e.client_ip, e.client_port, e.server_ip, e.txid,
               e.qname.lower(), e.qtype)
        if not e.is_response:
            self.pending.setdefault(key, [e.ts, None])
            return []
        found = []
        def hit(rule, severity, detail):
            found.append({"rule": rule, "severity": severity, "detail": detail})

        if self.trusted and e.server_ip not in self.trusted:
            hit("unexpected_resolver", "medium", e.server_ip)
        state = self.pending.get(key)
        answers = sorted(e.answers)
        if state is None:
            hit("unsolicited_response", "medium", "no matching query")
        elif state[1] is None:
            state[1] = answers
        elif state[1] != answers:
            hit("conflicting_response", "high", f"{state[1]} then {answers}")
        if "." in e.qname and not e.qname.lower().endswith(LOCAL_SUFFIXES):
            for a in e.answers:
                try:
                    ip = ipaddress.ip_address(a)
                except ValueError:
                    continue          # CNAME or other non-address record
                if ip.is_private or ip.is_loopback:
                    # 0.0.0.0 and :: are what ad blockers return
                    if not ip.is_unspecified:
                        hit("private_address", "medium", a)
        return found
