import os, queue, time, uuid
import requests
from scapy.all import DNS, IP, IPv6, UDP, AsyncSniffer

API = "http://127.0.0.1:8000/events"
buffer = queue.Queue(maxsize=5000)   # drop rather than exhaust memory
dropped = 0

def parse(pkt):
    if not (pkt.haslayer(DNS) and pkt.haslayer(UDP)):
        return None
    ip = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6] if pkt.haslayer(IPv6) else None
    d, udp = pkt[DNS], pkt[UDP]
    if ip is None or not d.qd:
        return None
    resp = bool(d.qr)
    answers, ttls = [], []
    for rr in (d.an or []):
        value = getattr(rr, "rdata", None)
        if value is None:
            continue
        if isinstance(value, bytes):
            value = value.decode(errors="replace")
        answers.append(str(value))
        ttls.append(int(rr.ttl))
    return {
        "event_id": str(uuid.uuid4()), "ts": float(pkt.time), "is_response": resp,
        "client_ip": ip.dst if resp else ip.src,
        "client_port": udp.dport if resp else udp.sport,
        "server_ip": ip.src if resp else ip.dst,
        "txid": d.id,
        "qname": d.qd[0].qname.decode(errors="replace").rstrip("."),
        "qtype": d.qd[0].qtype, "rcode": d.rcode,
        "answers": answers, "ttls": ttls,
    }

def on_packet(pkt):
    global dropped
    try:
        event = parse(pkt)
        if event:
            buffer.put_nowait(event)
    except queue.Full:
        dropped += 1
    except Exception as exc:          # malformed packets must not stop capture
        print("parse error:", exc)

def main():
    headers = {"X-API-Token": os.environ["API_TOKEN"]}
    sniffer = AsyncSniffer(filter="udp port 53", prn=on_packet, store=False,
                           iface=os.getenv("CAPTURE_IFACE") or None)
    sniffer.start()
    batch = []
    try:
        while True:
            time.sleep(0.5)
            while len(batch) < 500 and not buffer.empty():
                batch.append(buffer.get())
            if batch:
                try:
                    requests.post(API, json=batch, headers=headers,
                                  timeout=3).raise_for_status()
                    batch = []
                except requests.RequestException as exc:
                    print("backend unreachable, retrying:", exc)
    finally:
        sniffer.stop()

if __name__ == "__main__":
    main()
