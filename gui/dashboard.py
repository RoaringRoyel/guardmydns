"""The alert list, and why each alert was raised."""
import html, json, os, sys, time
import requests
from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (QApplication, QComboBox, QHBoxLayout, QLineEdit, QSplitter,
    QSystemTrayIcon, QTextEdit, QVBoxLayout, QWidget)
import theme
from widgets import Table, explain, label, when

LABELS = {"name_length": "name length", "label_count": "number of labels",
          "name_entropy": "name randomness", "is_aaaa": "IPv6 query",
          "rcode": "response code", "answer_count": "number of answers",
          "ttl_min": "lowest TTL", "ttl_max": "highest TTL",
          "reply_delay": "reply delay", "reply_number": "repeat reply",
          "ttl_change": "TTL change", "new_ip_share": "new IP address"}

def describe(alert):
    """Explanation of one alert as HTML. Domain names and answers come from the
    network, so every value is escaped."""
    event, esc = json.loads(alert["event"]), html.escape
    muted = f"style='color:{theme.C['muted']}'"

    def section(title, note, rows):
        cells = "".join(f"<tr><td {muted}>{esc(a)}&nbsp;&nbsp;&nbsp;</td><td>{esc(b)}</td></tr>"
                        for a, b in rows)
        return (f"<p style='margin-top:12px;margin-bottom:4px'><b>{title}</b> "
                f"<span {muted}>{esc(note)}</span></p><table cellpadding='2'>{cells}</table>")

    parts = [f"<p style='font-size:17px;margin-bottom:4px'><b>{esc(alert['qname'])}</b></p>",
             f"<p style='margin-top:0'><span style='color:{theme.STATUS[alert['severity']]}'>"
             f"●</span> {alert['severity'].title()} severity "
             f"<span {muted}>at {when(alert['ts'])}</span></p>",
             section("Reply", "", [("DNS server", event["server_ip"]),
                                   ("Answers", ", ".join(event["answers"]) or "none")])]
    findings = json.loads(alert["findings"])
    parts.append(section("Signatures and rules", "" if findings else "none matched",
        [(f["rule"].replace("_", " ").capitalize(), str(f["detail"])) for f in findings]))
    why = json.loads(alert["explanation"])
    if "autoencoder" in why:
        parts.append(section("Autoencoder",
            f"{alert['ae_score']:.2f} x threshold. Share of the error by feature:",
            [(LABELS[f["feature"]], f"{f['share']:.0%}") for f in why["autoencoder"]]))
    if "random_forest" in why:
        parts.append(section("Random Forest",
            f"{alert['rf_score']:.0%} forged. SHAP effects:",
            [(LABELS[f["feature"]], f"{abs(f['effect']):.2f} toward "
              f"{'forged' if f['effect'] > 0 else 'normal'}") for f in why["random_forest"]]))
    return "".join(parts)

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
                self.failed.emit(explain(exc))
            time.sleep(2)

class Dashboard(QWidget):
    new_alerts = Signal(int)
    notification_clicked = Signal()

    def __init__(self, poll=True):
        super().__init__(objectName="page")
        self.setWindowTitle("DNSGuard")
        self.alerts, self.shown, self.seen = [], [], None
        self.selected, self.detail_html = None, ""
        self.status = label("Connecting...", "muted", wrap=True)
        self.search = QLineEdit(placeholderText="Filter by domain", clearButtonEnabled=True)
        self.level = QComboBox()
        self.level.addItems(["All severities", "High", "Medium", "Low"])
        self.level.setMinimumSize(140, 32)
        self.search.textChanged.connect(self.render_rows)
        self.level.currentIndexChanged.connect(self.render_rows)
        self.table = Table(["Time", "Domain", "Severity", "Autoencoder", "Forest"],
                           [110, None, 110, 110, 80], severity_column=2)
        self.table.itemSelectionChanged.connect(self.select)
        self.detail = QTextEdit(readOnly=True)
        self.detail.document().setDocumentMargin(14)
        self.detail.setPlaceholderText("Select an alert to see why it was raised.")
        split = QSplitter(Qt.Vertical)
        split.setHandleWidth(10)
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setSizes([300, 260])
        controls = QHBoxLayout()
        controls.addWidget(self.search, 1)
        controls.addWidget(self.level)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(10)
        layout.addWidget(label("Alerts", "title"))
        layout.addWidget(self.status)
        layout.addLayout(controls)
        layout.addWidget(split, 1)
        self.tray = QSystemTrayIcon(theme.icon(), self)
        self.tray.setToolTip("DNSGuard")
        self.tray.messageClicked.connect(self.notification_clicked)
        self.tray.show()
        self.poller = Poller()
        self.poller.updated.connect(self.show_alerts)
        self.poller.failed.connect(self.status.setText)
        if poll:
            self.poller.start()

    def select(self):
        rows = self.table.selectionModel().selectedRows()
        if rows:
            alert = self.shown[rows[0].row()]
            self.selected = alert["event_id"]
            self.show_detail(describe(alert))

    def show_detail(self, text):
        if text != self.detail_html:     # unchanged text keeps its scroll position
            self.detail_html = text
            self.detail.setHtml(text)

    def show_alerts(self, alerts):
        self.alerts = alerts
        ids = {a["event_id"] for a in alerts if a["severity"] != "low"}
        new = ids - self.seen if self.seen is not None else set()
        self.seen = ids | (self.seen or set())
        if new:
            self.tray.showMessage("DNSGuard", f"{len(new)} new DNS alert(s)")
            self.new_alerts.emit(len(new))
        self.render_rows()

    def render_rows(self, *_):
        text, level = self.search.text().strip().lower(), self.level.currentText().lower()
        self.shown = [a for a in self.alerts if text in a["qname"].lower()
                      and (self.level.currentIndex() == 0 or a["severity"] == level)]
        total = len(self.alerts)
        self.status.setText(
            "No alerts. Nothing suspicious has been found." if not total else
            f"{total} recent alerts" if len(self.shown) == total else
            f"Showing {len(self.shown)} of {total} recent alerts")
        bar = self.table.verticalScrollBar()
        position = bar.value()
        self.table.blockSignals(True)
        self.table.fill([
            [when(a["ts"]), a["qname"], a["severity"],
             "" if a["ae_score"] is None else f"{a['ae_score']:.2f} x",
             "" if a["rf_score"] is None else f"{a['rf_score']:.0%}"] for a in self.shown])
        self.table.clearSelection()
        for row, a in enumerate(self.shown):
            if a["event_id"] == self.selected:   # keep the same alert selected
                self.table.selectRow(row)
                self.show_detail(describe(a))
        self.table.blockSignals(False)
        bar.setValue(position)

    def closeEvent(self, event):
        self.poller.requestInterruption()
        self.poller.wait(6000)
        event.accept()

if __name__ == "__main__":
    app = QApplication(sys.argv)
    theme.apply(app)
    win = Dashboard()
    win.resize(900, 640)
    win.show()
    sys.exit(app.exec())
