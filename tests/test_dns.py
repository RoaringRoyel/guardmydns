from scapy.all import DNS, DNSQR, DNSRR, IP, UDP
from capture import parse
from common import DnsEvent
from rules import Rules

Q = IP(src="192.168.1.5", dst="1.1.1.1")/UDP(sport=50000, dport=53)/DNS(
    id=7, rd=1, qd=DNSQR(qname="example.com"))

def reply(addr):
    return IP(src="1.1.1.1", dst="192.168.1.5")/UDP(sport=53, dport=50000)/DNS(
        id=7, qr=1, qd=DNSQR(qname="example.com"),
        an=DNSRR(rrname="example.com", ttl=60, rdata=addr))

def event(pkt):
    return DnsEvent(**parse(IP(bytes(pkt))))

def names(found):
    return [f["rule"] for f in found]

def test_normal_exchange():
    rules = Rules(["1.1.1.1"])
    assert rules.check(event(Q)) == []
    assert rules.check(event(reply("93.184.215.14"))) == []

def test_conflicting_private_reply():
    rules = Rules(["1.1.1.1"])
    rules.check(event(Q))
    rules.check(event(reply("93.184.215.14")))
    assert names(rules.check(event(reply("10.0.0.66")))) == [
        "conflicting_response", "private_address"]

def test_unsolicited_and_wrong_resolver():
    assert names(Rules(["9.9.9.9"]).check(event(reply("93.184.215.14")))) == [
        "unexpected_resolver", "unsolicited_response"]
