"""DNSGuard desktop app: run the system, train models and read alerts."""
import os
import pathlib
import re
import secrets
import shutil
import sys

import requests
from PySide6.QtCore import QProcess, QProcessEnvironment, QThread, QUrl, Signal, QTimer
from PySide6.QtGui import QDesktopServices, QFont
from PySide6.QtWidgets import (QApplication, QCheckBox, QFileDialog, QFormLayout,
    QGroupBox, QHBoxLayout, QLabel, QLineEdit, QMainWindow, QMessageBox,
    QPlainTextEdit, QPushButton, QSplitter, QTabWidget, QVBoxLayout, QWidget, QComboBox)
from PySide6.QtCore import Qt

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from dashboard import Dashboard
from live import LiveTraffic

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULTS = {"REDIS_PASSWORD": "", "API_TOKEN": "", "TRUSTED_RESOLVERS": "",
            "RETENTION_DAYS": "30"}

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

def button(text, action):
    b = QPushButton(text)
    b.clicked.connect(lambda _checked=False: action())
    return b

def group(title, *widgets):
    box = QGroupBox(title)
    layout = QHBoxLayout(box)
    for w in widgets:
        layout.addWidget(w)
    layout.addStretch()
    return box

class App(QMainWindow):
    def __init__(self, live=True):
        super().__init__()
        self.setWindowTitle("DNSGuard")
        self.config = read_env()
        if live:
            write_env(self.config)
        os.environ["API_TOKEN"] = self.config["API_TOKEN"]
        self.job, self.queue, self.capture, self.mlflow = None, [], None, None

        self.log = QPlainTextEdit(readOnly=True)
        self.log.setMaximumBlockCount(2000)
        mono = QFont("Consolas")
        mono.setStyleHint(QFont.Monospace)
        self.log.setFont(mono)
        self.alerts = Dashboard(poll=live)

        self.live = LiveTraffic(poll=live)
        tabs = QTabWidget()
        tabs.addTab(self.monitor_tab(), "Monitor")
        tabs.addTab(self.live, "Live traffic")
        tabs.addTab(self.alerts, "Alerts")
        tabs.addTab(self.training_tab(), "Training")
        tabs.addTab(self.settings_tab(), "Settings")
        self.tabs = tabs
        split = QSplitter(Qt.Vertical)
        split.addWidget(tabs)
        split.addWidget(self.log)
        split.setSizes([540, 180])
        self.setCentralWidget(split)

        self.health = Health()
        self.health.result.connect(self.show_health)
        if live:
            self.health.start()

    # ---------- tabs ----------
    def monitor_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        self.backend_label = QLabel("Backend: checking...")
        self.capture_label = QLabel("Capture: stopped")
        for label in (self.backend_label, self.capture_label):
            label.setStyleSheet("font-size: 18px; padding: 4px;")
            layout.addWidget(label)
        self.capture_button = button("Start capture", self.toggle_capture)
        layout.addWidget(group("1. Backend (Docker Desktop must be running)",
            button("Start system", lambda: self.run("Start system",
                   ["docker", "compose", "up", "-d", "--build"])),
            button("Stop system", self.stop_system)))
        layout.addWidget(group("2. Monitoring (needs Npcap)", self.capture_button))
        layout.addWidget(group("Tools",
            button("Update blocklist", self.update_blocklist),
            button("Send demo attacks", self.demo)))
        layout.addStretch()
        return page

    def training_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(group("1. Get data",
            button("Convert a .pcap file...", self.convert),
            button("Export my traffic", lambda: self.run("Export",
                   ["docker", "compose", "run", "--rm", "ml", "python", "export.py"]))))
        layout.addWidget(group("2. Pretrain on public data (optional)",
            button("Pretrain from a dataset...", self.pretrain)))
        self.use_pretrained = QCheckBox("Fine-tune from the pretrained model")
        self.data_box = QComboBox()
        self.data_box.setMinimumWidth(220)
        self.refresh_datasets()
        layout.addWidget(group("3. Train on my traffic", self.use_pretrained,
            button("Train", self.train)))
        layout.addWidget(group("4. Check results",
            QLabel("Test data:"), self.data_box,
            button("Refresh", self.refresh_datasets),
            button("Evaluate", self.evaluate),
            button("Open MLflow", self.open_mlflow)))
        layout.addWidget(group("5. Use the new models",
            button("Reload models", lambda: self.run("Reload models",
                   ["docker", "compose", "restart", "ml"]))))
        layout.addStretch()
        return page

    def settings_tab(self):
        page = QWidget()
        form = QFormLayout(page)
        self.fields = {}
        for key, label in (("TRUSTED_RESOLVERS", "My DNS servers (comma separated)"),
                           ("RETENTION_DAYS", "Keep alerts for (days)")):
            self.fields[key] = QLineEdit(self.config[key])
            form.addRow(label, self.fields[key])
        form.addRow(button("Detect my DNS servers", self.detect_dns))
        form.addRow(button("Save", self.save_settings))
        form.addRow(QLabel("Passwords are generated automatically and kept in .env.\n"
                           "After saving, press Start system again."))
        return page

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
        self.job = p = self.process(env)

        def done(code, _status=None):
            self.say(f"=== {title}: {'finished' if code == 0 else f'FAILED (code {code})'} ===")
            self.job = None
            self.refresh_datasets()
            if code == 0 and self.queue:
                self.run(*self.queue.pop(0))
            elif code != 0:
                self.queue.clear()

        def failed(error):
            if error == QProcess.FailedToStart:
                self.say(f"Could not start '{command[0]}'. Is it installed?")
                self.job = None
                self.queue.clear()

        p.finished.connect(done)
        p.errorOccurred.connect(failed)
        p.start(command[0], command[1:])
        return True

    def script(self, path, *args):
        return [sys.executable, str(ROOT / path), *args]

    # ---------- actions ----------
    def show_health(self, ok):
        self.backend_label.setText("Backend: running" if ok else "Backend: not reachable")
        self.backend_label.setStyleSheet("font-size: 18px; padding: 4px; color: "
                                         + ("green;" if ok else "#b00020;"))

    def toggle_capture(self):
        if self.capture:
            self.capture.kill()
            return
        self.capture = p = self.process()

        def stopped(*_):
            self.capture = None
            self.capture_button.setText("Start capture")
            self.capture_label.setText("Capture: stopped")

        def failed(error):
            if error == QProcess.FailedToStart:
                stopped()

        p.finished.connect(stopped)
        p.errorOccurred.connect(failed)
        self.capture_button.setText("Stop capture")
        self.capture_label.setText("Capture: running")
        command = self.script("agent/capture.py")
        p.start(command[0], command[1:])

    def stop_system(self):
        if self.capture:
            self.capture.kill()
        self.run("Stop system", ["docker", "compose", "down"])

    def update_blocklist(self):
        if not os.getenv("URLHAUS_AUTH_KEY"):
            self.say("Set the URLHAUS_AUTH_KEY environment variable first (see README).")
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
            self.say("No datasets/normal.jsonl yet. Capture traffic, then 'Export my traffic'.")
            return
        args = ["--data", str(data), "--out", "models", "--run-name", "train"]
        if self.use_pretrained.isChecked():
            model = ROOT / "models" / "pretrained" / "autoencoder.pt"
            if not model.exists():
                self.say("No pretrained model yet. Pretrain first or untick the box.")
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
            self.say("Automatic detection works on Windows only.")
            return
        p = self.process()

        def done(*_):
            found = re.findall(r"^\s*((?:\d{1,3}\.){3}\d{1,3})\s*$", output[0], re.M)
            if found:
                self.fields["TRUSTED_RESOLVERS"].setText(",".join(dict.fromkeys(found)))
            else:
                self.say("No DNS server found; enter it by hand.")

        output = [""]
        p.readyReadStandardOutput.disconnect()
        p.readyReadStandardOutput.connect(lambda: output.__setitem__(
            0, output[0] + bytes(p.readAllStandardOutput()).decode(errors="replace")))
        p.finished.connect(done)
        p.start("powershell", ["-NoProfile", "-Command",
                "(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses"])

    def save_settings(self):
        for key, field in self.fields.items():
            self.config[key] = field.text().replace(" ", "")
        write_env(self.config)
        self.say("Settings saved. Press 'Start system' to apply them.")

    def closeEvent(self, event):
        for p in (self.capture, self.mlflow, self.job):
            if p:
                p.kill()
                p.waitForFinished(2000)
        for thread in (self.health, self.alerts.poller, self.live.poller):
            thread.requestInterruption()
            thread.wait(6000)
        event.accept()

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = App()
    window.resize(960, 760)
    window.show()
    sys.exit(app.exec())
