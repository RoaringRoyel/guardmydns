import json, os, sys, time
import requests
from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QHeaderView, QLabel,
    QMainWindow, QPlainTextEdit, QSplitter, QStyle, QSystemTrayIcon,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

COLOURS = {"high": "#f9bebe", "medium": "#f9dca4", "low": "#e0e0e0"}
LABELS = {"name_length": "name length", "label_count": "number of labels",
          "name_entropy": "name randomness", "is_aaaa": "IPv6 query",
          "rcode": "response code", "answer_count": "number of answers",
          "ttl_min": "lowest TTL", "ttl_max": "highest TTL",
          "reply_delay": "reply delay", "reply_number": "repeat reply",
          "ttl_change": "TTL change", "new_ip_share": "new IP address"}

def describe(alert):
    """Plain-text explanation of one alert."""
    event = json.loads(alert["event"])
    lines = [f"{alert['qname']}   severity: {alert['severity']}",
             f"resolver {event['server_ip']}   answers: "
             f"{', '.join(event['answers']) or 'none'}", "", "Signatures and rules:"]
    findings = json.loads(alert["findings"])
    lines += [f"  {f['rule']}: {f['detail']}" for f in findings] or ["  none matched"]
    why = json.loads(alert["explanation"])
    if "autoencoder" in why:
        lines += ["", f"Autoencoder: {alert['ae_score']:.2f} x threshold. "
                      "Features rebuilt worst:"]
        lines += [f"  {LABELS[f['feature']]}: {f['share']:.0%} of the error"
                  for f in why["autoencoder"]]
    if "random_forest" in why:
        lines += ["", f"Random Forest: {alert['rf_score']:.0%} forged. SHAP effects:"]
        lines += [f"  {LABELS[f['feature']]}: {abs(f['effect']):.2f} toward "
                  f"{'forged' if f['effect'] > 0 else 'normal'}"
                  for f in why["random_forest"]]
    return "\n".join(lines)

class Poller(QThread):
    updated = Signal(list)
    failed = Signal(str)

    def run(self):
        headers = {"X-API-Token": os.environ["API_TOKEN"]}
        while not self.isInterruptionRequested():
            try:
                res = requests.get("http://127.0.0.1:8000/alerts",
                                   headers=headers, timeout=3)
                res.raise_for_status()
                self.updated.emit(res.json())
            except requests.RequestException as exc:
                self.failed.emit(str(exc))
            time.sleep(2)

class Dashboard(QMainWindow):
    def __init__(self, poll=True):
        super().__init__()
        self.setWindowTitle("DNSGuard")
        self.alerts, self.seen, self.selected = [], None, None
        self.status = QLabel("Connecting...")
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["Time", "Domain", "Severity", "Autoencoder", "Forest"])
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.cellClicked.connect(self.select)
        self.detail = QPlainTextEdit(readOnly=True)
        self.detail.setPlaceholderText("Select an alert to see why it was raised.")
        split = QSplitter(Qt.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setSizes([300, 260])
        box = QWidget()
        layout = QVBoxLayout(box)
        layout.addWidget(self.status)
        layout.addWidget(split)
        self.setCentralWidget(box)
        self.tray = QSystemTrayIcon(
            self.style().standardIcon(QStyle.SP_MessageBoxWarning), self)
        self.tray.show()
        self.poller = Poller()
        self.poller.updated.connect(self.show_alerts)
        self.poller.failed.connect(lambda m: self.status.setText("Offline: " + m))
        if poll:
            self.poller.start()

    def select(self, row, _column=0):
        self.selected = self.alerts[row]["event_id"]
        self.detail.setPlainText(describe(self.alerts[row]))

    def show_alerts(self, alerts):
        self.alerts = alerts
        ids = {a["event_id"] for a in alerts if a["severity"] != "low"}
        new = ids - self.seen if self.seen is not None else set()
        self.seen = ids | (self.seen or set())
        if new:
            self.tray.showMessage("DNSGuard", f"{len(new)} new DNS alert(s)")
        self.status.setText(f"{len(alerts)} recent alerts")
        self.table.setRowCount(len(alerts))
        for row, a in enumerate(alerts):
            values = [time.strftime("%H:%M:%S", time.localtime(a["ts"])), a["qname"],
                      a["severity"],
                      "" if a["ae_score"] is None else f"{a['ae_score']:.2f} x",
                      "" if a["rf_score"] is None else f"{a['rf_score']:.0%}"]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 2:
                    item.setBackground(QColor(COLOURS[value]))
                    item.setForeground(QColor("black"))
                self.table.setItem(row, col, item)
        self.table.clearSelection()
        for row, a in enumerate(alerts):
            if a["event_id"] == self.selected:   # keep the same alert selected
                self.table.selectRow(row)
                text = describe(a)
                if text != self.detail.toPlainText():
                    self.detail.setPlainText(text)

    def closeEvent(self, event):
        self.poller.requestInterruption()
        self.poller.wait(6000)
        event.accept()

if __name__ == "__main__":
    app = QApplication(sys.argv)
    win = Dashboard()
    win.resize(900, 640)
    win.show()
    sys.exit(app.exec())
