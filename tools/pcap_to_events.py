"""Convert a capture file (for example from CIC IoT 2023) to DNSGuard events.
Usage: python tools/pcap_to_events.py capture.pcap datasets/out.jsonl
The output has no labels: check which replies are forged yourself."""
import json
import pathlib
import sys
sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "agent"))
from scapy.all import PcapReader
from capture import parse

def main(source, target):
    count = 0
    with PcapReader(source) as packets, open(target, "w") as out:
        for pkt in packets:
            try:
                event = parse(pkt)
            except Exception:
                continue
            if event:
                out.write(json.dumps(event) + "\n")
                count += 1
    print(f"{count} DNS events written to {target}")

if __name__ == "__main__":
    main(*sys.argv[1:3])
