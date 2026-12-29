"""Offline data: synthetic normal traffic (for trying the pipeline only) and
forged replies injected into normal traffic (the labelled data).
Works on plain dicts and needs only the standard library."""
import random
import uuid

def _ip(rng, private=False):
    if private:
        return f"192.168.{rng.randint(0, 3)}.{rng.randint(2, 254)}"
    return f"{rng.choice([23, 34, 93, 104, 142, 151])}.{rng.randint(0, 255)}." \
           f"{rng.randint(0, 255)}.{rng.randint(1, 254)}"

def _uid(rng):
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))

def synthetic(n=6000, seed=0, start=1_700_000_000.0, resolver="192.168.1.1"):
    """n query/reply pairs. This is NOT real traffic."""
    rng = random.Random(seed)
    words = ["cdn", "api", "img", "mail", "news", "shop", "static", "video", "app", "login"]
    sites = []
    for i in range(200):
        name = f"{rng.choice(words)}.site{i}.com"
        pool = [_ip(rng) for _ in range(rng.choice([1, 1, 2, 4, 8]))]
        sites.append((name, pool, rng.choice([60, 300, 3600, 86400])))
    events, ts = [], start
    for _ in range(n):
        ts += rng.expovariate(2.0)
        name, pool, ttl = sites[int(len(sites) * rng.random() ** 2)]
        q = {"event_id": _uid(rng), "ts": ts, "is_response": False,
             "client_ip": "192.168.1.5", "client_port": rng.randint(49152, 65535),
             "server_ip": resolver, "txid": rng.randint(0, 65535), "qname": name,
             "qtype": 1, "rcode": 0, "answers": [], "ttls": []}
        missing = rng.random() < 0.03
        answers = [] if missing else rng.sample(pool, min(len(pool), rng.choice([1, 1, 2])))
        left = rng.randint(max(1, ttl // 4), ttl)
        a = q | {"event_id": _uid(rng), "is_response": True,
                 "ts": ts + min(2.0, rng.lognormvariate(-3.9, 0.7)),
                 "rcode": 3 if missing else 0, "answers": answers,
                 "ttls": [left] * len(answers)}
        events += [q, a]
    return sorted(events, key=lambda e: e["ts"])

def inject(events, rate=0.05, seed=1):
    """Add forged replies. Returns (events, ids of the forged ones).
    race: forged arrives first, real one follows.  late: forged arrives second.
    replace: the real reply never arrives.  blind: wrong transaction ID."""
    rng = random.Random(seed)
    asked = {(e["client_port"], e["txid"], e["qname"]): e["ts"]
             for e in events if not e["is_response"]}
    out, forged = [], set()
    for e in events:
        sent = asked.get((e["client_port"], e["txid"], e["qname"]))
        if not (e["is_response"] and e["answers"] and sent is not None
                and rng.random() < rate):
            out.append(e)
            continue
        kind = rng.choice(["race", "late", "replace", "blind"])
        delay = max(0.0005, e["ts"] - sent)
        count = rng.choice([1, 1, 2])
        ttl = e["ttls"][0] if e["ttls"] and rng.random() < 0.4 \
            else rng.choice([1, 5, 30, 60, 300, 3600, 86400, 604800])
        fake = e | {"event_id": _uid(rng),
                    "answers": [_ip(rng, rng.random() < 0.2) for _ in range(count)],
                    "ttls": [ttl] * count,
                    "ts": sent + delay * rng.uniform(0.05, 0.9)}
        if kind == "late":
            fake["ts"] = e["ts"] + rng.uniform(0.001, 0.2)
        if kind == "blind":
            fake["txid"] = (e["txid"] + rng.randint(1, 60000)) % 65536
        forged.add(fake["event_id"])
        out += [fake] if kind == "replace" else [e, fake]
    return sorted(out, key=lambda e: e["ts"]), forged
