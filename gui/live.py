"""Live view of every DNS reply DNSGuard has checked, normal ones included."""
import os
import time
import requests
from PySide6.QtCore import QThread, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QHBoxLayout, QHeaderView,
    QLabel, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

COLOURS = {"high": "#f9bebe", "medium": "#f9dca4", "low": "#e0e0e0", None: "#caecc8"}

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
                self.failed.emit(str(exc))
            for _ in range(20):
                if self.isInterruptionRequested():
                    return
                self.msleep(100)

class LiveTraffic(QWidget):
    def __init__(self, poll=True):
        super().__init__()
        self.status = QLabel("Waiting for the backend...")
        self.status.setStyleSheet("font-size: 16px; padding: 4px;")
        self.pause = QCheckBox("Pause the list")
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["Time", "Domain", "Your IP", "DNS server", "Answer", "Status"])
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(1, QHeaderView.Stretch)
        header.setSectionResizeMode(4, QHeaderView.Stretch)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        top = QHBoxLayout()
        top.addWidget(self.status)
        top.addStretch()
        top.addWidget(self.pause)
        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.table)
        self.poller = Poller()
        self.poller.updated.connect(self.show_rows)
        self.poller.failed.connect(lambda m: self.status.setText("Offline: " + m))
        if poll:
            self.poller.start()

    def show_rows(self, rows):
        if not rows:
            self.status.setText("Connected, but no DNS replies yet. Is capture running?")
            return
        age = max(0, time.time() - max(r["ts"] for r in rows))
        flagged = sum(r["severity"] is not None for r in rows)
        state = "Receiving" if age < 30 else "Nothing new"
        self.status.setText(f"{state}: last reply {age:.0f} s ago. "
                            f"{flagged} of the last {len(rows)} replies flagged.")
        if self.pause.isChecked():
            return
        self.table.setRowCount(len(rows))
        for row, r in enumerate(rows):
            severity = r["severity"]
            values = [time.strftime("%H:%M:%S", time.localtime(r["ts"])), r["qname"],
                      r["client_ip"], r["server_ip"],
                      ", ".join(r["answers"]) or "no address",
                      severity or "OK"]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 5:
                    item.setBackground(QColor(COLOURS[severity]))
                    item.setForeground(QColor("black"))
                self.table.setItem(row, col, item)
