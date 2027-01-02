"""What each program uses now, daily and monthly reports, and kernel access."""
import csv
import json
import pathlib
import sqlite3
import sys

from PySide6.QtCore import QProcess, Qt, QTimer, Signal
from PySide6.QtWidgets import (QButtonGroup, QCheckBox, QComboBox, QFileDialog, QFrame,
    QHBoxLayout, QLineEdit, QPushButton, QScrollArea, QSplitter, QStackedWidget, QVBoxLayout,
    QWidget)

sys.path.append(str(pathlib.Path(__file__).resolve().parents[1] / "agent"))
import usage_store
from widgets import BarList, StatusLine, Table, button, card, label, row

DATABASE = pathlib.Path(__file__).resolve().parents[1] / "data" / "activity.db"

def size(value):
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1000 or unit == "GB":
            return f"{value:.0f} {unit}" if unit in ("B", "KB") else f"{value:,.1f} {unit}"
        value /= 1024

def rate(value):
    return f"{size(value)}/s" if value >= 1 else "–"

def duration(seconds):
    if seconds < 60:
        return f"{seconds:.0f} s"
    minutes = int(seconds // 60)
    return f"{minutes} min" if minutes < 60 else f"{minutes // 60} h {minutes % 60:02d} min"

def some(show):
    """Show amounts that round to nothing as a dash, so that the rest stands out."""
    return lambda value: show(value) if value >= 0.5 else "–"

# key in a report row, name, how to show it
MEASURES = (("ram", "RAM", size), ("cpu", "CPU time", duration),
            ("traffic", "Traffic", size), ("screen", "Screen time", duration),
            ("io", "Disk and device I/O", size))

class TopTile(QFrame):
    """The program that leads in one measure."""
    def __init__(self, caption):
        super().__init__(objectName="card")
        self.name, self.note = label("–", "name"), label("", "muted")
        self.full = ""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(2)
        for w in (label(caption, "muted"), self.name, self.note):
            w.setMinimumWidth(10)           # long names are shortened, never widen the page
            layout.addWidget(w)

    def set(self, name, note=""):
        self.full = name
        self.note.setText(note)
        self.resizeEvent(None)

    def resizeEvent(self, _event):
        self.name.ensurePolished()
        self.name.setText(self.name.fontMetrics().elidedText(
            self.full, Qt.ElideMiddle, max(self.width() - 34, 40)))

def top_tiles(captions):
    tiles, layout = {}, QHBoxLayout()
    layout.setSpacing(12)
    for key, caption in captions:
        tiles[key] = TopTile(caption)
        layout.addWidget(tiles[key], 1)
    return tiles, layout

class SortedTable(Table):
    """Click a header to sort. Columns: (key, title, width, how to show, is a number)."""
    def __init__(self, columns, sort):
        super().__init__([c[1] for c in columns], [c[2] for c in columns],
                         numeric=[i for i, c in enumerate(columns) if c[4]])
        self.columns, self.sort, self.descending, self.data = columns, sort, True, []
        self.setSelectionMode(Table.NoSelection)
        self.setFocusPolicy(Qt.NoFocus)
        self.setMinimumHeight(180)
        self.setWordWrap(False)
        self.setTextElideMode(Qt.ElideMiddle)
        self.horizontalHeader().setSectionsClickable(True)
        self.horizontalHeader().sectionClicked.connect(self.sort_by)
        self.show_arrow()

    def show_arrow(self):
        for i, (key, title, *_) in enumerate(self.columns):
            arrow = ("  ↓" if self.descending else "  ↑") if key == self.sort else ""
            self.horizontalHeaderItem(i).setText(title + arrow)

    def sort_by(self, column):
        key, number = self.columns[column][0], self.columns[column][4]
        self.descending = not self.descending if key == self.sort else number
        self.sort = key
        self.show_arrow()
        self.show_data(self.data)

    def show_data(self, data):
        def order(item):
            value = item[self.sort]
            return value.lower() if isinstance(value, str) else value
        self.data = sorted(data, key=order, reverse=self.descending)
        self.fill([[c[3](item[c[0]]) for c in self.columns] for item in self.data])

def percent(value):
    return f"{value:.1f}%"

class LiveView(QWidget):
    def __init__(self):
        super().__init__()
        self.rows = []
        self.tiles, tiles = top_tiles((("ram", "Most RAM now"), ("cpu", "Most CPU now"),
                                       ("traffic", "Most traffic now"), ("io", "Most I/O now")))
        self.search = QLineEdit(placeholderText="Filter by program", clearButtonEnabled=True)
        self.each = QCheckBox("Show every process")
        common = [("cpu", "CPU", 80, percent, True), ("ram", "RAM", 100, size, True),
                  ("io", "Disk and I/O", 120, rate, True),
                  ("net_in", "Download", 110, rate, True), ("net_out", "Upload", 110, rate, True)]
        self.grouped = SortedTable([("name", "Program", None, str, False),
                                    ("count", "Processes", 100, str, True)] + common, "ram")
        self.single = SortedTable([("name", "Program", None, str, False),
                                   ("pid", "PID", 100, str, True)] + common, "ram")
        self.single.hide()
        self.search.textChanged.connect(self.render_rows)
        self.each.toggled.connect(self.render_rows)
        controls = QHBoxLayout()
        controls.setSpacing(16)
        controls.addWidget(self.search, 1)
        controls.addWidget(self.each)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        layout.addLayout(tiles)
        layout.addLayout(controls)
        layout.addWidget(self.grouped, 1)
        layout.addWidget(self.single, 1)

    def showEvent(self, _event):
        self.render_rows()

    def show_rows(self, rows):
        self.rows = rows
        if self.isVisible():
            self.render_rows()

    def render_rows(self, *_):
        groups = {}
        for r in self.rows:
            g = groups.setdefault(r["name"], {"name": r["name"], "count": 0, "cpu": 0, "ram": 0,
                                              "io": 0, "net_in": 0, "net_out": 0})
            g["count"] += r["pid"] is not None
            for key in ("cpu", "ram", "io", "net_in", "net_out"):
                g[key] += r[key]
        for g in groups.values():
            g["traffic"] = g["net_in"] + g["net_out"]
        for key, show in (("ram", size), ("cpu", percent), ("traffic", rate), ("io", rate)):
            best = max(groups.values(), key=lambda g: g[key], default=None)
            if best and best[key] > 0:
                self.tiles[key].set(best["name"], show(best[key]))
            else:
                self.tiles[key].set("–")
        text, every = self.search.text().strip().lower(), self.each.isChecked()
        self.grouped.setVisible(not every)
        self.single.setVisible(every)
        data = [r for r in self.rows if r["pid"] is not None] if every else groups.values()
        (self.single if every else self.grouped).show_data(
            [r for r in data if text in r["name"].lower()])

class ReportView(QWidget):
    def __init__(self, database):
        super().__init__()
        self.database, self.rows = database, []
        self.kind, self.period, self.measure = QComboBox(), QComboBox(), QComboBox()
        self.kind.addItems(["Daily report", "Monthly report"])
        self.measure.addItems([m[1] for m in MEASURES])
        self.measure.setCurrentIndex(3)
        for box, width in ((self.kind, 140), (self.period, 140), (self.measure, 180)):
            box.setMinimumSize(width, 32)
        self.export_button = button("Export CSV...", self.export)
        self.status = label("", "muted", wrap=True)
        self.tiles, tiles = top_tiles((
            ("ram", "Most RAM"), ("cpu", "Most CPU time"), ("traffic", "Most traffic"),
            ("screen", "Most screen time")))
        self.bars = BarList()
        self.table = SortedTable([
            ("app", "Program", None, str, False),
            ("screen", "Screen time", 110, some(duration), True),
            ("cpu", "CPU time", 95, some(duration), True),
            ("ram", "Avg. RAM", 90, some(size), True),
            ("ram_peak", "Peak RAM", 90, some(size), True),
            ("net_in", "Download", 90, some(size), True),
            ("net_out", "Upload", 80, some(size), True),
            ("io", "I/O", 80, some(size), True)], "screen")
        self.table.setMinimumHeight(320)
        chart = card("Top programs", "")
        chart.layout().addLayout(row(self.measure))
        chart.layout().addWidget(self.bars)
        body = QWidget(objectName="page")
        layout = QVBoxLayout(body)
        layout.setContentsMargins(0, 0, 4, 0)
        layout.setSpacing(12)
        layout.addLayout(row(self.kind, self.period, self.export_button))
        layout.addWidget(self.status)
        layout.addLayout(tiles)
        layout.addWidget(chart)
        layout.addWidget(self.table, 1)
        area = QScrollArea(widgetResizable=True)
        area.setWidget(body)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(area)
        self.kind.currentIndexChanged.connect(self.refresh)
        self.period.activated.connect(self.refresh)
        self.measure.currentIndexChanged.connect(self.show_bars)
        self.timer = QTimer(self, interval=15000)
        self.timer.timeout.connect(self.refresh)

    def showEvent(self, _event):
        self.refresh()
        self.timer.start()

    def hideEvent(self, _event):
        self.timer.stop()

    def refresh(self, *_):
        recorded, self.rows, chosen = 0, [], self.period.currentText()
        newest = self.period.currentIndex() <= 0
        periods, problem = [], ""
        if pathlib.Path(self.database).exists():
            con = None
            try:
                con = usage_store.connect(self.database)
                periods = usage_store.periods(con, self.kind.currentIndex() == 1)
                if periods:
                    # follow a new day or month unless an older one was picked
                    chosen = chosen if chosen in periods and not newest else periods[0]
                    recorded, self.rows = usage_store.report(con, chosen)
            except sqlite3.Error as exc:
                problem = f"The records could not be read: {exc}"
            finally:
                if con:
                    con.close()
        if periods != [self.period.itemText(i) for i in range(self.period.count())]:
            self.period.clear()
            self.period.addItems(periods)
        self.period.setCurrentText(chosen)
        self.export_button.setEnabled(bool(self.rows))
        self.status.setText(problem or (
            f"Recorded for {duration(recorded)}. Nothing is recorded while DNSGuard is closed."
            if periods else "Nothing recorded yet. The first totals appear after a few seconds."))
        for key, _, show in MEASURES[:4]:
            total = sum(r[key] for r in self.rows)
            best = max(self.rows, key=lambda r: r[key], default=None)
            if best and best[key] > 0:
                part = "on average" if key == "ram" else f"{best[key] / total:.0%} of the total"
                self.tiles[key].set(best["app"], f"{show(best[key])}, {part}")
            else:
                self.tiles[key].set("–")
        self.table.show_data(self.rows)
        self.show_bars()

    def show_bars(self, *_):
        key, _, show = MEASURES[self.measure.currentIndex()]
        best = sorted(self.rows, key=lambda r: -r[key])[:8]
        self.bars.show_items([(r["app"], r[key]) for r in best if r[key] > 0], show)

    def export(self, path=None):
        period = self.period.currentText()
        path = path or QFileDialog.getSaveFileName(
            self, "Save report", str(pathlib.Path.home() / f"dnsguard-usage-{period}.csv"),
            "CSV (*.csv)")[0]
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                out = csv.writer(f)
                out.writerow(["Period", "Program", "Screen time (s)", "CPU time (s)",
                              "Running time (s)", "Average RAM (bytes)", "Peak RAM (bytes)",
                              "Download (bytes)", "Upload (bytes)", "I/O (bytes)"])
                for r in self.table.data:
                    # a leading = + - @ would be run as a formula by Excel
                    name = "'" + r["app"] if r["app"][:1] in "=+-@" else r["app"]
                    out.writerow([period, name] + [round(r[k]) for k in (
                        "screen", "cpu", "running", "ram", "ram_peak", "net_in", "net_out", "io")])
        except OSError as exc:
            self.status.setText(f"The report was not saved: {exc}")
        else:
            self.status.setText(f"Saved to {path}")

class KernelView(QWidget):
    scan_requested = Signal()

    def __init__(self):
        super().__init__()
        self.result = {"drivers": [], "processes": []}
        self.scan_button = button("Scan", self.scan_requested.emit, primary=True)
        self.status = label("Programs never run inside the Windows kernel; drivers do. This lists "
            "every loaded driver, and the programs with the right to load one.", "muted", wrap=True)
        self.capable = QCheckBox("Only with kernel access or a driver", checked=True)
        self.third = QCheckBox("Only third-party", checked=True)
        self.programs = SortedTable([
            ("name", "Program", None, str, False), ("pid", "PID", 80, str, True),
            ("access", "Kernel access", 140, str, False), ("company", "Maker", 200, str, False),
            ("drivers", "Drivers by the same maker", 240, ", ".join, False)], "access")
        self.drivers = SortedTable([
            ("file", "Driver", 170, str, False), ("title", "Description", None, str, False),
            ("company", "Maker", 170, str, False), ("signature", "Signature", 90, str, False),
            ("path", "File", None, str, False)], "company")
        for table in (self.programs, self.drivers):
            table.descending = False
            table.show_arrow()
            table.setMinimumHeight(120)
        self.programs_title, self.drivers_title = label("Programs", "heading"), label(
            "Loaded drivers", "heading")
        split = QSplitter(Qt.Vertical)
        split.setHandleWidth(10)
        for title, check, table in ((self.programs_title, self.capable, self.programs),
                                    (self.drivers_title, self.third, self.drivers)):
            part = QWidget()
            box = QVBoxLayout(part)
            box.setContentsMargins(0, 0, 0, 0)
            head = QHBoxLayout()
            head.addWidget(title, 1)
            head.addWidget(check)
            box.addLayout(head)
            box.addWidget(table, 1)
            split.addWidget(part)
            check.toggled.connect(self.render_rows)
        top = QHBoxLayout()
        top.addWidget(self.status, 1)
        top.addWidget(self.scan_button)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        layout.addLayout(top)
        layout.addWidget(split, 1)

    def show_result(self, result):
        self.result = result
        drivers, people = result["drivers"], result["processes"]
        bad = sum(d["signature"] not in ("Valid", "Memory only") for d in drivers)
        hidden = sum(p["access"] == "Unknown" for p in people)
        text = (f"{len(drivers)} drivers loaded, {sum(d['third_party'] for d in drivers)} from "
                f"third parties, {bad or 'none'} without a valid signature. "
                f"{sum(p['access'] == 'Can load drivers' for p in people)} processes can load "
                "drivers.")
        if hidden:
            text += f" Windows hid {hidden} processes" + (
                "." if result.get("admin") else
                "; run DNSGuard as administrator to check more of them.")
        self.status.setText(text)
        self.render_rows()

    def render_rows(self, *_):
        people = [p for p in self.result["processes"] if not self.capable.isChecked()
                  or p["access"] in ("Kernel", "Can load drivers") or p["drivers"]]
        drivers = [d for d in self.result["drivers"]
                   if d["third_party"] or not self.third.isChecked()]
        self.programs_title.setText(f"Programs ({len(people)})")
        self.drivers_title.setText(f"Loaded drivers ({len(drivers)})")
        self.programs.show_data(people)
        self.drivers.show_data(drivers)

class ProcessesPage(QWidget):
    """`process` makes a QProcess, `script` the command for a Python file."""
    recording_changed = Signal(bool)

    def __init__(self, process, script, say, record=True, database=DATABASE):
        super().__init__(objectName="page")
        self.process, self.script, self.say = process, script, say
        self.recorder = self.scanner = None
        self.stopping = False
        self.state = StatusLine("Not recording")
        self.record = QCheckBox("Record program usage", checked=record)
        self.record.toggled.connect(self.toggle)
        self.live, self.reports, self.kernel = LiveView(), ReportView(database), KernelView()
        self.kernel.scan_requested.connect(self.scan)
        self.views, self.sections = QStackedWidget(), QButtonGroup(self)
        tabs = QHBoxLayout()
        for i, (name, view) in enumerate((("Live", self.live), ("Reports", self.reports),
                                          ("Kernel access", self.kernel))):
            b = QPushButton(name, checkable=True, checked=i == 0)
            b.setProperty("role", "section")
            b.setFocusPolicy(Qt.TabFocus)
            self.sections.addButton(b, i)
            self.views.addWidget(view)
            tabs.addWidget(b)
        tabs.addStretch()
        self.sections.idClicked.connect(self.go)
        head = QHBoxLayout()
        head.addWidget(label("Processes", "title"), 1)
        head.addWidget(self.record)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(10)
        layout.addLayout(head)
        layout.addWidget(self.state)
        layout.addLayout(tabs)
        layout.addWidget(self.views, 1)

    def go(self, index):
        self.sections.button(index).setChecked(True)
        self.views.setCurrentIndex(index)
        if index == 2 and not self.kernel.result["drivers"]:
            self.scan()

    # ---------- recorder ----------
    def toggle(self, on):
        self.recording_changed.emit(on)
        self.start() if on else self.stop()

    def start(self):
        if self.recorder or not self.record.isChecked():
            return
        self.stopping = False
        self.recorder = p = self.process()
        p.setProcessChannelMode(QProcess.SeparateChannels)
        p.readyReadStandardOutput.disconnect()
        p.readyReadStandardOutput.connect(lambda: self.read(p))
        errors = []
        p.readyReadStandardError.connect(lambda: errors.append(
            bytes(p.readAllStandardError()).decode(errors="replace").strip()))

        def ended(*_):
            self.recorder = None
            self.live.show_rows([])
            if self.stopping:
                self.state.set("Not recording", "low")
                self.start()            # the box may have been ticked again meanwhile
            else:
                text = "\n".join(filter(None, errors)) or "The recorder stopped unexpectedly."
                self.say(text)
                self.state.set(text.splitlines()[-1], "high")

        p.finished.connect(ended)
        p.errorOccurred.connect(
            lambda error: ended() if error == QProcess.FailedToStart else None)
        self.state.set("Starting...", "low")
        command = self.script("agent/activity.py")
        p.start(command[0], command[1:])

    def read(self, p):
        reading = None
        while p.canReadLine():
            reading = bytes(p.readLine())       # only the newest one matters
        if reading and not self.stopping:
            data = json.loads(reading)
            self.state.set("Recording. " + data["problem"] if data["problem"] else "Recording",
                           "medium" if data["problem"] else "ok")
            self.live.show_rows(data["rows"])

    def stop(self):
        if self.recorder:
            self.stopping = True
            self.recorder.closeWriteChannel()   # the recorder saves, then ends

    def close_down(self):
        """The app is closing: let the recorder save its last seconds."""
        self.record.blockSignals(True)
        self.record.setChecked(False)
        for p, polite in ((self.recorder, True), (self.scanner, False)):
            if p:
                self.stopping = True
                if polite:
                    p.closeWriteChannel()
                if not polite or not p.waitForFinished(4000):
                    p.kill()
                    p.waitForFinished(2000)

    # ---------- kernel scan ----------
    def scan(self):
        if self.scanner:
            return
        self.scanner = p = self.process()
        p.setProcessChannelMode(QProcess.SeparateChannels)
        p.readyReadStandardOutput.disconnect()
        self.kernel.scan_button.setEnabled(False)
        self.kernel.status.setText("Scanning drivers and checking their signatures...")

        def ended(*_):
            self.scanner = None
            self.kernel.scan_button.setEnabled(True)
            try:
                self.kernel.show_result(json.loads(bytes(p.readAllStandardOutput())))
            except ValueError:
                self.say(bytes(p.readAllStandardError()).decode(errors="replace"))
                self.kernel.status.setText("The scan failed. The reason is in the log.")

        p.finished.connect(ended)
        p.errorOccurred.connect(
            lambda error: ended() if error == QProcess.FailedToStart else None)
        command = self.script("agent/kernel_scan.py")
        p.start(command[0], command[1:])
