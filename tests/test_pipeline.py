import numpy as np
from common import DnsEvent
from features import NAMES, Tracker
from models import AutoEncoder, decide
from signatures import Signatures
import dataset
import lab

def test_signatures(tmp_path):
    f = tmp_path / "b.txt"
    f.write_text("127.0.0.1 bad.example\n203.0.113.9\n")
    s = Signatures(str(f))
    base = dict(event_id="1", ts=1, client_ip="a", client_port=1, server_ip="b",
                txid=1, qtype=1)
    assert s.check(DnsEvent(**base, is_response=False, qname="x.bad.example"))
    assert s.check(DnsEvent(**base, is_response=True, qname="ok.com",
                            answers=["203.0.113.9"]))
    assert not s.check(DnsEvent(**base, is_response=False, qname="good.example"))

def test_severity():
    weak, strong = [{"severity": "medium"}], [{"severity": "high"}]
    assert decide(strong, False, True) == "high"
    assert decide(weak, True, True) == "medium"
    assert decide(weak, False, False) == "medium"
    assert decide(weak, False, True) == "low"
    assert decide([], True, True) == "low"
    assert decide([], False, True) is None

def test_features_and_autoencoder(tmp_path):
    events = lab.synthetic(n=600)
    X, y, _ = dataset.table(events)
    assert X.shape == (600, len(NAMES)) and y.sum() == 0
    model = AutoEncoder.fit(X, epochs=5)
    model.save(tmp_path / "a.pt")
    again = AutoEncoder.load(tmp_path / "a.pt")
    assert np.allclose(model.errors(X[:10]), again.errors(X[:10]))
    assert len(model.explain(X[0])) == 3

def test_injection_is_labelled():
    mixed, forged = lab.inject(lab.synthetic(n=600), rate=0.1)
    _, y, _ = dataset.table(mixed, forged)
    assert y.sum() == len(forged) > 20

def test_flagged_reply_does_not_enter_history():
    t = Tracker()
    base = dict(client_ip="a", client_port=1, server_ip="b", txid=1, qname="x.com",
                qtype=1, is_response=True, ttls=[60])
    t.add(DnsEvent(event_id="1", ts=1, answers=["1.1.1.1"], **base))
    t.add(DnsEvent(event_id="2", ts=2, answers=["6.6.6.6"], **base), trusted_reply=False)
    x = t.add(DnsEvent(event_id="3", ts=3, answers=["6.6.6.6"], **base))
    assert x[NAMES.index("new_ip_share")] == 1.0
