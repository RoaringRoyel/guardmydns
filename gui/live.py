"""Live view of every DNS reply DNSGuard has checked, normal ones included."""
import os
import time
import requests
from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import QCheckBox, QHBoxLayout, QLineEdit, QVBoxLayout, QWidget
from widgets import Table, explain, label, when

class Poller(QThread):
    updated = Signal(list)
    failed = Signal(str)

    def run(self):
        while not self.isInterruptionRequested():
            try:
                res = requests.get("http://127.0.0.1:8000/traffic", timeout=3,
                                   headers={"X-API-Token": os.environ["API_TOKEN"]})
                res.raise_for_status()
                self.updated.emit(res.json())
            except requests.RequestException as exc:
                self.failed.emit(explain(exc))
            for _ in range(20):
                if self.isInterruptionRequested():
                    return
                self.msleep(100)

class LiveTraffic(QWidget):
    def __init__(self, poll=True):
        super().__init__(objectName="page")
        self.rows = []
        self.status = label("Waiting for the backend...", "muted", wrap=True)
        self.search = QLineEdit(placeholderText="Filter by domain or address",
                                clearButtonEnabled=True)
        self.flagged = QCheckBox("Flagged only")
        self.pause = QCheckBox("Pause the list")
        self.search.textChanged.connect(self.render_rows)
        self.flagged.toggled.connect(self.render_rows)
        self.table = Table(["Time", "Domain", "Your IP", "DNS server", "Answer", "Status"],
                           [110, None, 130, 130, None, 110], severity_column=5)
        controls = QHBoxLayout()
        controls.setSpacing(16)
        controls.addWidget(self.search, 1)
        controls.addWidget(self.flagged)
        controls.addWidget(self.pause)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(10)
        layout.addWidget(label("Live traffic", "title"))
        layout.addWidget(self.status)
        layout.addLayout(controls)
        layout.addWidget(self.table, 1)
        self.poller = Poller()
        self.poller.updated.connect(self.show_rows)
        self.poller.failed.connect(self.status.setText)
        if poll:
            self.poller.start()

    def show_rows(self, rows):
        if rows:
            age = max(0, time.time() - max(r["ts"] for r in rows))
            flagged = sum(r["severity"] is not None for r in rows)
            state = (f"Receiving: last reply {age:.0f} s ago" if age < 30 else
                     f"Nothing new: last reply at {when(time.time() - age)}")
            self.status.setText(f"{state}. {flagged} of the last {len(rows)} replies flagged.")
        else:
            self.status.setText("Connected, but no DNS replies yet. Is capture running?")
        if not self.pause.isChecked():
            self.rows = rows
            self.render_rows()

    def matches(self, r):
        text = self.search.text().strip().lower()
        return ((r["severity"] is not None or not self.flagged.isChecked()) and
                any(text in v.lower() for v in
                    (r["qname"], r["client_ip"], r["server_ip"], *r["answers"])))

    def render_rows(self, *_):
        self.table.fill([
            [when(r["ts"]), r["qname"], r["client_ip"], r["server_ip"],
             ", ".join(r["answers"]) or "no address", r["severity"] or "ok"]
            for r in self.rows if self.matches(r)])
