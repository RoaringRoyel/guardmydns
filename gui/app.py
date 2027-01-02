"""DNSGuard desktop app: run the system, train models and read alerts."""
import ctypes
import ipaddress
import os
import pathlib
import re
import secrets
import shutil
import sys
import time

import requests
from PySide6.QtCore import QProcess, QProcessEnvironment, Qt, QThread, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QKeySequence, QShortcut
from PySide6.QtWidgets import (QApplication, QButtonGroup, QCheckBox, QComboBox, QFileDialog,
    QFormLayout, QFrame, QHBoxLayout, QLineEdit, QMainWindow, QMessageBox, QPlainTextEdit,
    QProgressBar, QPushButton, QScrollArea, QSplitter, QStackedWidget, QVBoxLayout, QWidget)

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import theme
from dashboard import Dashboard
from live import LiveTraffic
from processes import ProcessesPage
from widgets import ActivityChart, StatusLine, Tile, button, card, label, row, when

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULTS = {"REDIS_PASSWORD": "", "API_TOKEN": "", "TRUSTED_RESOLVERS": "",
            "RETENTION_DAYS": "30", "RECORD_ACTIVITY": "1"}

def read_env():
    values = dict(DEFAULTS)
    path = ROOT / ".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    for key in ("REDIS_PASSWORD", "API_TOKEN"):
        if values[key] in ("", "change-me", "change-me-too"):
            values[key] = secrets.token_hex(16)     # generate strong defaults
    return values

def write_env(values):
    text = "".join(f"{k}={v}\n" for k, v in values.items())
    (ROOT / ".env").write_text(text, encoding="utf-8")

class Health(QThread):
    result = Signal(bool)

    def run(self):
        while not self.isInterruptionRequested():
            try:
                ok = requests.get("http://127.0.0.1:8000/health", timeout=2).ok
            except requests.RequestException:
                ok = False
            self.result.emit(ok)
            for _ in range(30):
                if self.isInterruptionRequested():
                    return
                self.msleep(100)

def settings_error(resolvers, days):
    """Why these settings cannot be saved, or None if they are fine."""
    for address in filter(None, resolvers.split(",")):
        try:
            ipaddress.ip_address(address)
        except ValueError:
            return f"'{address}' is not an IP address."
    try:
        if 0 < float(days) < float("inf"):
            return None
    except ValueError:
        pass
    return "The number of days must be greater than 0."

def scroll_page(title, subtitle):
    """A scrolling page and the layout to fill."""
    page = QWidget(objectName="page")
    layout = QVBoxLayout(page)
    layout.setContentsMargins(24, 20, 24, 20)
    layout.setSpacing(12)
    layout.addWidget(label(title, "title"))
    layout.addWidget(label(subtitle, "muted", wrap=True))
    area = QScrollArea(widgetResizable=True)
    area.setWidget(page)
    return area, layout

class App(QMainWindow):
    def __init__(self, live=True):
        super().__init__()
        self.setWindowTitle("DNSGuard")
        self.config = read_env()
        if live:
            write_env(self.config)
        os.environ["API_TOKEN"] = self.config["API_TOKEN"]
        self.job, self.queue, self.capture, self.mlflow = None, [], None, None
        self.stopping_capture = False
        self.task_buttons = []       # disabled while a task runs
        self.unread = 0

        self.alerts = Dashboard(poll=live)
        self.live = LiveTraffic(poll=live)
        self.activity = ProcessesPage(self.process, self.script, self.say,
                                      record=self.config["RECORD_ACTIVITY"] != "0")
        self.activity.recording_changed.connect(self.save_recording)
        self.pages, self.nav = QStackedWidget(), QButtonGroup(self)
        split = QSplitter(Qt.Vertical)
        split.addWidget(self.pages)
        split.addWidget(self.log_panel())
        split.setStretchFactor(0, 1)
        split.setCollapsible(0, False)
        split.setCollapsible(1, False)
        central = QWidget()
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self.sidebar())
        layout.addWidget(split, 1)
        self.setCentralWidget(central)
        central.setFocusPolicy(Qt.ClickFocus)
        central.setFocus()
        self.setMinimumSize(860, 560)

        self.live.poller.updated.connect(self.show_traffic)
        self.live.poller.failed.connect(lambda _: self.show_traffic(None))
        self.alerts.poller.updated.connect(self.show_alert_counts)
        self.alerts.poller.failed.connect(lambda _: self.show_alert_counts(None))
        self.alerts.new_alerts.connect(self.count_unread)
        self.alerts.notification_clicked.connect(self.open_alerts)

        self.health = Health()
        self.health.result.connect(self.show_health)
        if live:
            self.health.start()
            self.activity.start()

    # ---------- layout ----------
    def sidebar(self):
        bar = QFrame(objectName="sidebar")
        bar.setFixedWidth(190)
        layout = QVBoxLayout(bar)
        layout.setContentsMargins(12, 18, 12, 16)
        layout.setSpacing(4)
        logo = label()
        logo.setPixmap(theme.icon().pixmap(24, 24))
        layout.addLayout(row(logo, label("DNSGuard", "brand")))
        layout.addSpacing(14)
        for i, (name, page) in enumerate((("Overview", self.overview_page()),
                ("Live traffic", self.live), ("Alerts", self.alerts),
                ("Processes", self.activity),
                ("Training", self.training_page()), ("Settings", self.settings_page()))):
            self.pages.addWidget(page)
            b = QPushButton(name, checkable=True, checked=i == 0)
            b.setProperty("role", "nav")
            b.setFocusPolicy(Qt.TabFocus)    # the focus ring is for keyboard use only
            b.setToolTip(f"Ctrl+{i + 1}")
            self.nav.addButton(b, i)
            layout.addWidget(b)
            QShortcut(QKeySequence(f"Ctrl+{i + 1}"), self, b.click)
        self.nav.idClicked.connect(self.go)
        layout.addStretch()
        return bar

    def go(self, index):
        self.nav.button(index).setChecked(True)
        self.pages.setCurrentIndex(index)
        if self.pages.currentWidget() is self.alerts:
            self.unread = 0
            self.nav.button(index).setText("Alerts")

    def open_alerts(self):
        self.setWindowState(self.windowState() & ~Qt.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()
        self.go(self.pages.indexOf(self.alerts))

    def count_unread(self, count):
        if self.pages.currentWidget() is not self.alerts:
            self.unread += count
            self.nav.button(self.pages.indexOf(self.alerts)).setText(
                f"Alerts ({self.unread} new)")

    def log_panel(self):
        panel = QFrame(objectName="log")
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(16, 8, 16, 8)
        layout.setSpacing(6)
        self.task = StatusLine("No task running")
        self.progress = QProgressBar(textVisible=False)
        self.progress.setRange(0, 0)
        self.progress.setFixedSize(120, 4)
        self.progress.hide()
        self.log = QPlainTextEdit(readOnly=True)
        self.log.setMaximumBlockCount(2000)
        self.log.setMinimumHeight(110)
        self.log_toggle = button("Show log", lambda: self.show_log(self.log.isHidden()))
        self.log_clear = button("Clear", self.log.clear)
        top = QHBoxLayout()
        top.addWidget(self.task, 1)
        for w in (self.progress, self.log_clear, self.log_toggle):
            top.addWidget(w)
        layout.addLayout(top)
        layout.addWidget(self.log, 1)
        self.log_box = panel
        self.show_log(False)
        return panel

    def show_log(self, visible):
        self.log.setVisible(visible)
        self.log_clear.setVisible(visible)
        self.log_toggle.setText("Hide log" if visible else "Show log")
        self.log_box.setMaximumHeight(16777215 if visible else 52)

    def task_button(self, text, action, primary=False):
        b = button(text, action, primary)
        self.task_buttons.append(b)
        return b

    def overview_page(self):
        area, layout = scroll_page("Overview",
            "DNS replies on this PC, checked by signatures, rules and two models.")
        self.backend_label = StatusLine("Checking...")
        self.capture_label = StatusLine("Stopped")
        self.capture_button = button("Start capture", self.toggle_capture, primary=True)
        backend = card("1. System", "Runs in Docker Desktop, which must be open.",
            self.task_button("Start system", lambda: self.run("Start system",
                ["docker", "compose", "up", "-d", "--build"]), primary=True),
            self.task_button("Stop system", self.stop_system))
        capture = card("2. Capture", "Reads DNS packets on this PC. Needs Npcap.",
                       self.capture_button)
        controls = QHBoxLayout()
        controls.setSpacing(12)
        for box, state in ((backend, self.backend_label), (capture, self.capture_label)):
            box.layout().insertWidget(1, state)
            controls.addWidget(box, 1)
        layout.addLayout(controls)

        self.tiles = {"replies": Tile("Last reply"), "flagged": Tile("Flagged replies"),
                      "high": Tile("High alerts"), "medium": Tile("Medium alerts")}
        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        for tile in self.tiles.values():
            tiles.addWidget(tile, 1)
        layout.addLayout(tiles)

        self.chart = ActivityChart()
        self.chart_note = label("", "muted")
        box = card("Replies over time", "")
        box.layout().addWidget(self.chart_note)
        box.layout().addWidget(self.chart, 1)
        layout.addWidget(box, 1)
        layout.addWidget(card("Tools", "Refresh the list of known bad domains, or add fake "
            "attacks to see how alerts look.",
            self.task_button("Update blocklist", self.update_blocklist),
            self.task_button("Send demo attacks", self.demo)))
        self.show_traffic(None)
        self.show_alert_counts(None)
        return area

    def training_page(self):
        area, layout = scroll_page("Training",
            "Teach the models what normal traffic looks like on your network.")
        layout.addWidget(card("1. Get data",
            "Export what you captured, or convert a capture file. Training needs at least "
            "2,000 replies; aim for 10,000 or more.",
            self.task_button("Export my traffic", lambda: self.run("Export",
                ["docker", "compose", "run", "--rm", "ml", "python", "export.py"]),
                primary=True),
            self.task_button("Convert a .pcap file...", self.convert)))
        layout.addWidget(card("2. Pretrain (optional)",
            "Start from normal public traffic before you train on your own.",
            self.task_button("Pretrain from a dataset...", self.pretrain)))
        self.use_pretrained = QCheckBox("Fine-tune from the pretrained model")
        self.data_box = QComboBox()
        self.data_box.setMinimumSize(220, 32)
        self.refresh_datasets()
        layout.addWidget(card("3. Train", "Uses your exported traffic.",
            self.task_button("Train", self.train, primary=True), self.use_pretrained))
        layout.addWidget(card("4. Check the results",
            "Test the models on a dataset, and compare runs in MLflow.",
            self.data_box, button("Refresh", self.refresh_datasets),
            self.task_button("Evaluate", self.evaluate),
            button("Open MLflow", self.open_mlflow)))
        layout.addWidget(card("5. Use the new models",
            "Restarts the scorer so that it loads the newest models.",
            self.task_button("Reload models", lambda: self.run("Reload models",
                ["docker", "compose", "restart", "ml"]))))
        layout.addStretch()
        return area

    def settings_page(self):
        area, layout = scroll_page("Settings",
            "Passwords are generated automatically and kept in .env.")
        self.fields = {}
        form = QFormLayout()
        form.setHorizontalSpacing(16)
        form.setVerticalSpacing(10)
        for key, text, hint in (
                ("TRUSTED_RESOLVERS", "My DNS servers", "For example 192.168.1.1, 1.1.1.1"),
                ("RETENTION_DAYS", "Keep alerts for (days)", "30")):
            self.fields[key] = QLineEdit(self.config[key], placeholderText=hint)
            form.addRow(label(text), self.fields[key])
        self.settings_note = label("After saving, press Start system again.", "muted", wrap=True)
        box = card("Monitoring", "Replies from any DNS server that is not in this list "
                   "raise an alert. Separate addresses with commas.")
        box.layout().addLayout(form)
        box.layout().addLayout(row(button("Save", self.save_settings, primary=True),
                                   button("Detect my DNS servers", self.detect_dns)))
        box.layout().addWidget(self.settings_note)
        layout.addWidget(box)
        layout.addStretch()
        return area

    # ---------- overview data ----------
    def show_traffic(self, rows):
        """rows is None while the backend is offline."""
        self.chart.show_rows(rows)
        if not rows:
            self.chart_note.setText("")
            note = "Offline" if rows is None else "No replies yet"
            self.tiles["replies"].set("–", note)
            self.tiles["flagged"].set("–", note)
            return
        newest = max(r["ts"] for r in rows)
        age = max(0, time.time() - newest)
        flagged = sum(r["severity"] is not None for r in rows)
        self.chart_note.setText(f"The last {len(rows)} replies. See Live traffic for each one.")
        self.tiles["replies"].set(
            f"{age:.0f} s ago" if age < 60 else f"{age / 60:.0f} min ago" if age < 3600
            else f"{age / 3600:.0f} h ago" if age < 172800 else f"{age / 86400:.0f} days ago",
            f"at {when(newest)}")
        self.tiles["flagged"].set(str(flagged), f"of the last {len(rows)}")

    def show_alert_counts(self, alerts):
        for level in ("high", "medium"):
            if alerts is None:
                self.tiles[level].set("–", "Offline")
            else:
                self.tiles[level].set(str(sum(a["severity"] == level for a in alerts)),
                                      f"of the last {len(alerts)} alerts" if alerts
                                      else "No alerts")

    # ---------- processes ----------
    def process(self, extra_env=None):
        p = QProcess(self)
        p.setWorkingDirectory(str(ROOT))
        p.setProcessChannelMode(QProcess.MergedChannels)
        env = QProcessEnvironment.systemEnvironment()
        env.insert("MLFLOW_DISABLE_AGENT_HINT", "1")
        for key, value in {**self.config, "PYTHONUNBUFFERED": "1",
                           "BLOCKLIST": str(ROOT / "signatures" / "blocklist.txt"),
                           **(extra_env or {})}.items():
            env.insert(key, value)
        p.setProcessEnvironment(env)
        p.readyReadStandardOutput.connect(lambda: self.say(
            bytes(p.readAllStandardOutput()).decode(errors="replace")))
        return p

    def say(self, text):
        text = text.rstrip()
        if text:
            self.log.appendPlainText(text)

    def run(self, title, command, env=None):
        """Run one task at a time and show its output."""
        if self.job:
            self.say("Please wait: another task is still running.")
            return False
        self.say(f"\n=== {title} ===")
        self.set_busy(title)
        self.job = p = self.process(env)

        def done(code, _status=None):
            self.say(f"=== {title}: {'finished' if code == 0 else f'FAILED (code {code})'} ===")
            self.job = None
            self.refresh_datasets()
            if code == 0 and self.queue:
                self.run(*self.queue.pop(0))
            elif code == 0:
                self.set_idle(f"{title}: finished", "ok")
            else:
                self.queue.clear()
                self.set_idle(f"{title}: failed (code {code})", "high")

        def failed(error):
            if error == QProcess.FailedToStart:
                self.say(f"Could not start '{command[0]}'. Is it installed?")
                self.job = None
                self.queue.clear()
                self.set_idle(f"{title}: could not start", "high")

        p.finished.connect(done)
        p.errorOccurred.connect(failed)
        p.start(command[0], command[1:])
        return True

    def set_busy(self, title):
        self.task.set(f"{title}: running...", "medium")
        self.progress.show()
        for b in self.task_buttons:
            b.setEnabled(False)

    def set_idle(self, text, state):
        self.task.set(text, state)
        self.progress.hide()
        for b in self.task_buttons:
            b.setEnabled(True)
        if state == "high":
            self.show_log(True)      # the reason is in the log

    def notice(self, text):
        """Something the user has to do before a button can work."""
        self.say(text)
        self.task.set(text, "medium")

    def script(self, path, *args):
        return [sys.executable, str(ROOT / path), *args]

    # ---------- actions ----------
    def show_health(self, ok):
        self.backend_label.set("Running" if ok else "Not running", "ok" if ok else "low")

    def set_capture(self, running, text, state):
        self.capture_label.set(text, state)
        self.capture_button.setText("Stop capture" if running else "Start capture")

    def toggle_capture(self):
        if self.capture:
            self.stop_capture()
            return
        self.stopping_capture = False
        self.capture = p = self.process()

        def stopped(*_):
            self.capture = None
            if self.stopping_capture:
                self.set_capture(False, "Stopped", "low")
            else:
                self.set_capture(False, "Stopped unexpectedly, see the log", "high")
                self.show_log(True)

        def failed(error):
            if error == QProcess.FailedToStart:
                stopped()

        p.finished.connect(stopped)
        p.errorOccurred.connect(failed)
        self.set_capture(True, "Running", "ok")
        command = self.script("agent/capture.py")
        p.start(command[0], command[1:])

    def stop_capture(self):
        if self.capture:
            self.stopping_capture = True
            self.capture.kill()

    def stop_system(self):
        self.stop_capture()
        self.run("Stop system", ["docker", "compose", "down"])

    def update_blocklist(self):
        if not os.getenv("URLHAUS_AUTH_KEY"):
            self.notice("Set the URLHAUS_AUTH_KEY environment variable first (see README).")
        elif self.run("Update blocklist", self.script("tools/update_signatures.py")):
            self.queue.append(("Reload blocklist",
                               ["docker", "compose", "restart", "analyzer"]))

    def demo(self):
        answer = QMessageBox.question(self, "Demo attacks",
            "This adds FAKE traffic to your captured data and alerts.\n"
            "Do not export or train on it afterwards. Continue?")
        if answer == QMessageBox.Yes:
            self.run("Demo attacks", self.script("tools/demo.py"))

    def pick(self, title, pattern):
        return QFileDialog.getOpenFileName(self, title, str(ROOT / "datasets"), pattern)[0]

    def convert(self, source=None):
        source = source or self.pick("Choose a capture", "Captures (*.pcap *.pcapng)")
        if not source:
            return
        stem = pathlib.Path(source).stem
        target = str(ROOT / "datasets" / f"{stem}.jsonl")
        tshark = shutil.which("tshark") or r"C:\Program Files\Wireshark\tshark.exe"
        large = os.path.getsize(source) > 200_000_000
        if large and os.path.exists(tshark):   # keep only DNS first: far faster
            small = str(ROOT / "datasets" / f"{stem}_dns.pcapng")
            if self.run("Keep DNS packets only",
                        [tshark, "-r", source, "-Y", "udp.port==53", "-w", small]):
                self.queue.append(("Convert", self.script(
                    "tools/pcap_to_events.py", small, target)))
            return
        if large:
            self.say("Large file without Wireshark: conversion will be very slow.")
        self.run("Convert", self.script("tools/pcap_to_events.py", source, target))

    def refresh_datasets(self):
        current = self.data_box.currentText()
        names = sorted(p.name for p in (ROOT / "datasets").glob("*.jsonl"))
        self.data_box.clear()
        self.data_box.addItems(names)
        if current in names:
            self.data_box.setCurrentText(current)
        elif "normal.jsonl" in names:
            self.data_box.setCurrentText("normal.jsonl")

    def pretrain(self, data=None):
        data = data or self.pick("Choose normal public data", "Events (*.jsonl)")
        if data:   # public data has its own DNS servers, so leave resolvers empty
            self.run("Pretrain", self.script("backend/train.py", "--data", data,
                     "--out", "models/pretrained", "--run-name", "pretrain"),
                     {"TRUSTED_RESOLVERS": ""})

    def train(self):
        data = ROOT / "datasets" / "normal.jsonl"
        if not data.exists():
            self.notice("No datasets/normal.jsonl yet. Capture traffic, then 'Export my traffic'.")
            return
        args = ["--data", str(data), "--out", "models", "--run-name", "train"]
        if self.use_pretrained.isChecked():
            model = ROOT / "models" / "pretrained" / "autoencoder.pt"
            if not model.exists():
                self.notice("No pretrained model yet. Pretrain first or untick the box.")
                return
            args[-1] = "finetune"
            args += ["--pretrained", str(model)]
        self.data_box.setCurrentText("normal.jsonl")
        self.run("Train", self.script("backend/train.py", *args))

    def evaluate(self):
        name = self.data_box.currentText()
        if name:
            self.run("Evaluate", self.script("backend/evaluate.py", "--data",
                     str(ROOT / "datasets" / name), "--models", "models"))

    def open_mlflow(self):
        if not self.mlflow or self.mlflow.state() == QProcess.NotRunning:
            self.mlflow = self.process()
            self.mlflow.start(sys.executable, ["-m", "mlflow", "ui",
                              "--backend-store-uri", "sqlite:///mlflow.db"])
        QTimer.singleShot(6000, lambda: QDesktopServices.openUrl(
            QUrl("http://127.0.0.1:5000")))

    def detect_dns(self):
        if sys.platform != "win32":
            self.settings_note.setText("Automatic detection works on Windows only.")
            return
        p = self.process()

        def done(*_):
            found = re.findall(r"^\s*((?:\d{1,3}\.){3}\d{1,3})\s*$", output[0], re.M)
            if found:
                self.fields["TRUSTED_RESOLVERS"].setText(",".join(dict.fromkeys(found)))
                self.settings_note.setText("Found your DNS servers. Press Save to keep them.")
            else:
                self.settings_note.setText("No DNS server found; enter it by hand.")

        output = [""]
        p.readyReadStandardOutput.disconnect()
        p.readyReadStandardOutput.connect(lambda: output.__setitem__(
            0, output[0] + bytes(p.readAllStandardOutput()).decode(errors="replace")))
        p.finished.connect(done)
        p.start("powershell", ["-NoProfile", "-Command",
                "(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses"])

    def save_settings(self):
        values = {k: f.text().replace(" ", "") for k, f in self.fields.items()}
        error = settings_error(values["TRUSTED_RESOLVERS"], values["RETENTION_DAYS"])
        if error:
            self.settings_note.setText(f"Not saved. {error}")
            return
        self.config.update(values)
        write_env(self.config)
        self.settings_note.setText("Saved. Press Start system on the Overview page to apply.")

    def save_recording(self, on):
        self.config["RECORD_ACTIVITY"] = "1" if on else "0"
        write_env(self.config)

    def closeEvent(self, event):
        self.activity.close_down()
        self.stopping_capture = True
        self.alerts.tray.hide()
        for p in (self.capture, self.mlflow, self.job):
            if p:
                p.kill()
                p.waitForFinished(2000)
        for thread in (self.health, self.alerts.poller, self.live.poller):
            thread.requestInterruption()
            thread.wait(6000)
        event.accept()

if __name__ == "__main__":
    if sys.platform == "win32":     # show our icon in the taskbar, not Python's
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("DNSGuard")
    app = QApplication(sys.argv)
    theme.apply(app)
    window = App()
    window.resize(1080, min(900, app.primaryScreen().availableGeometry().height() - 60))
    window.show()
    sys.exit(app.exec())
