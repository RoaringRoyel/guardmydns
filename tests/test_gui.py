import json
import os
import pathlib
import sys
import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "gui"))
from PySide6.QtWidgets import QApplication
import app as gui
from widgets import buckets, tick_step

@pytest.fixture
def window():
    QApplication.instance() or QApplication([])
    w = gui.App(live=False)
    yield w
    w.close()

def alert(n, severity, qname="x.com"):
    return {"event_id": str(n), "ts": 1000.0 + n, "qname": qname, "severity": severity,
            "ae_score": None, "rf_score": None, "findings": "[]", "explanation": "{}",
            "event": json.dumps({"server_ip": "1.1.1.1", "answers": []})}

def reply(ts, severity=None, qname="x.com"):
    return {"ts": ts, "severity": severity, "qname": qname, "client_ip": "10.0.0.2",
            "server_ip": "1.1.1.1", "answers": ["9.9.9.9"]}

def test_buckets_keep_every_reply():
    for now in (1000.5, 1100, 90000, 9e8):
        rows = [reply(1000), reply(1000.2, "high"), reply(now), reply(now + 5)]
        _, _, counts = buckets(rows, now)
        assert len(counts) <= 41
        assert sum(ok for ok, _ in counts) == 3 and sum(f for _, f in counts) == 1

def test_tick_step():
    assert [tick_step(n) for n in (1, 4, 5, 20, 21, 200)] == [1, 1, 2, 5, 10, 50]

def test_alert_filter_selects_the_shown_row(window):
    page = window.alerts
    page.show_alerts([alert(1, "low", "a.com"), alert(2, "high", "b.com")])
    page.level.setCurrentText("High")
    page.table.selectRow(0)
    assert page.selected == "2" and "b.com" in page.detail.toPlainText()
    page.level.setCurrentIndex(0)
    assert page.table.selectionModel().selectedRows()[0].row() == 1

def test_domain_names_are_not_read_as_html(window):
    name = "<img src=x><b>evil</b>.com"
    window.alerts.show_alerts([alert(1, "high", name)])
    window.alerts.table.selectRow(0)
    assert name in window.alerts.detail.toPlainText()
    assert "<b>" not in window.alerts.table.item(0, 1).toolTip()

def test_unread_badge(window):
    window.alerts.show_alerts([])
    window.alerts.show_alerts([alert(1, "high")])
    assert window.nav.button(2).text() == "Alerts (1 new)"
    window.go(2)
    assert window.nav.button(2).text() == "Alerts"

def test_live_filter(window):
    page = window.live
    page.show_rows([reply(1000, qname="good.com"), reply(1001, "high", "bad.com")])
    page.flagged.setChecked(True)
    assert page.table.rowCount() == 1 and page.table.item(0, 1).text() == "bad.com"
    page.search.setText("good")
    assert page.table.rowCount() == 0

def test_settings_are_checked_before_saving(window, monkeypatch):
    saved = []
    monkeypatch.setattr(gui, "write_env", saved.append)
    window.fields["TRUSTED_RESOLVERS"].setText("1.1.1.1, nonsense")
    window.save_settings()
    assert not saved
    window.fields["TRUSTED_RESOLVERS"].setText("1.1.1.1, 9.9.9.9")
    window.save_settings()
    assert saved[0]["TRUSTED_RESOLVERS"] == "1.1.1.1,9.9.9.9"

def test_tasks_disable_buttons_and_report_failure(window):
    window.run("Nothing", ["no-such-program-here"])
    for _ in range(50):
        QApplication.processEvents()
    assert window.job is None and window.task_buttons[0].isEnabled()
    assert "could not start" in window.task.text.text() and not window.log.isHidden()
