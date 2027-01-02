"""Small building blocks used by the app's pages."""
import html
import math
import time

import requests
from PySide6.QtCore import QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QPainter, QPainterPath
from PySide6.QtWidgets import (QAbstractItemView, QFrame, QHBoxLayout, QHeaderView, QLabel,
    QPushButton, QStyledItemDelegate, QTableWidget, QTableWidgetItem, QToolTip, QVBoxLayout,
    QWidget)

import theme

def label(text="", role=None, wrap=False):
    w = QLabel(text)
    w.setTextFormat(Qt.PlainText)
    w.setWordWrap(wrap)
    if role:
        w.setProperty("role", role)
    return w

def button(text, action, primary=False):
    b = QPushButton(text)
    if primary:
        b.setProperty("role", "primary")
    b.clicked.connect(lambda _checked=False: action())
    return b

def row(*widgets):
    layout = QHBoxLayout()
    layout.setSpacing(8)
    for w in widgets:
        layout.addWidget(w)
    layout.addStretch()
    return layout

def card(title, help_text, *widgets):
    """A titled box with one line of help and a row of controls."""
    box = QFrame(objectName="card")
    layout = QVBoxLayout(box)
    layout.setContentsMargins(16, 12, 16, 14)
    layout.setSpacing(8)
    layout.addWidget(label(title, "heading"))
    if help_text:
        layout.addWidget(label(help_text, "muted", wrap=True))
    if widgets:
        layout.addLayout(row(*widgets))
    return box

def explain(exc):
    """A short message for a failed request to the backend."""
    response = getattr(exc, "response", None)
    if response is not None and response.status_code == 401:
        return "The backend rejected the API token. Press Start system to apply the current one."
    if isinstance(exc, (requests.ConnectionError, requests.Timeout)):
        return "The backend is not reachable. Press Start system on the Overview page."
    return f"Backend error: {exc}"

def when(ts):
    """Time of day, with the date when it was not today."""
    t = time.localtime(ts)
    today = time.localtime()[:3] == t[:3]
    return time.strftime("%H:%M:%S" if today else "%d %b %H:%M", t)

class StatusLine(QWidget):
    """A coloured dot and a text, for example: (green) Running."""
    def __init__(self, text, state="low"):
        super().__init__()
        self.dot, self.text = QLabel("●"), label(text, "heading")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(7)
        layout.addWidget(self.dot)
        layout.addWidget(self.text)
        layout.addStretch()
        self.set(text, state)

    def set(self, text, state):
        self.text.setText(text)
        self.dot.setStyleSheet(f"color: {theme.STATUS[state]};")

class Tile(QFrame):
    """One number with a caption."""
    def __init__(self, caption):
        super().__init__(objectName="card")
        self.value, self.note = label("–", "value"), label("", "muted")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(2)
        for w in (label(caption, "muted"), self.value, self.note):
            layout.addWidget(w)

    def set(self, value, note=""):
        self.value.setText(value)
        self.note.setText(note)

class SeverityDelegate(QStyledItemDelegate):
    """Draws a severity as a coloured dot with its name on a tinted pill."""
    def paint(self, painter, option, index):
        super().paint(painter, option, index)   # the cell has no text, only UserRole data
        name = index.data(Qt.UserRole)
        if not name:
            return
        colour, text = QColor(theme.STATUS[name]), name.upper() if name == "ok" else name.title()
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)
        width = option.fontMetrics.horizontalAdvance(text) + 32
        pill = QRectF(option.rect.x() + 8, option.rect.center().y() - 10, width, 21)
        tint = QColor(colour)
        tint.setAlpha(45)
        painter.setPen(Qt.NoPen)
        painter.setBrush(tint)
        painter.drawRoundedRect(pill, 10, 10)
        painter.setBrush(colour)
        painter.drawEllipse(QRectF(pill.x() + 9, pill.center().y() - 4, 8, 8))
        painter.setPen(QColor(theme.C["text"]))
        painter.drawText(pill.adjusted(22, 0, 0, 0), Qt.AlignVCenter | Qt.AlignLeft, text)
        painter.restore()

class Table(QTableWidget):
    """Read-only rows. `widths` has one entry per column; None means stretch."""
    def __init__(self, headers, widths, severity_column=None, numeric=()):
        super().__init__(0, len(headers))
        self.severity_column, self.numeric = severity_column, numeric
        self.setHorizontalHeaderLabels(headers)
        for col, width in enumerate(widths):
            if width is None:
                self.horizontalHeader().setSectionResizeMode(col, QHeaderView.Stretch)
            else:
                self.setColumnWidth(col, width)
        self.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.horizontalHeader().setHighlightSections(False)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(34)
        self.setShowGrid(False)
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setSelectionMode(QAbstractItemView.SingleSelection)
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        for col in numeric:
            self.horizontalHeaderItem(col).setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
        if severity_column is not None:
            self.setItemDelegateForColumn(severity_column, SeverityDelegate(self))

    def fill(self, rows):
        self.setRowCount(len(rows))
        for r, values in enumerate(rows):
            for col, value in enumerate(values):
                item = QTableWidgetItem()
                if col == self.severity_column:
                    item.setData(Qt.UserRole, value)
                    item.setData(Qt.AccessibleTextRole, value)
                else:
                    item.setText(value)
                    if col in self.numeric:
                        item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                    # domain names come from the network: never let Qt read them as HTML
                    item.setToolTip(f"<span>{html.escape(value)}</span>" if value else "")
                self.setItem(r, col, item)

WIDTHS = (1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 43200, 86400)

def buckets(rows, now, most=40):
    """Count replies in equal time steps up to now: (start, step, [[ok, flagged], ...])."""
    first = min(r["ts"] for r in rows)
    span = max(now - first, 1)
    step = next((w for w in WIDTHS if span / w < most), math.ceil(span / (most - 1)))
    start = math.floor(first / step)
    counts = [[0, 0] for _ in range(max(math.floor(now / step) - start, 0) + 1)]
    for r in rows:
        i = min(math.floor(r["ts"] / step) - start, len(counts) - 1)
        counts[i][r["severity"] is not None] += 1
    return start * step, step, counts

def tick_step(top):
    """A round step that gives at most four gridlines."""
    size = 1
    while True:
        for factor in (1, 2, 5):
            if top <= factor * size * 4:
                return factor * size
        size *= 10

class ActivityChart(QWidget):
    """Stacked columns: normal and flagged replies over time."""
    LEFT, RIGHT, TOP, BOTTOM = 40, 12, 32, 24

    def __init__(self):
        super().__init__()
        self.data, self.hover = None, None
        self.empty = "No traffic yet. Start the system, then start capture."
        self.setMouseTracking(True)
        self.setMinimumHeight(190)
        self.setAccessibleName("DNS replies over time")

    def sizeHint(self):
        return QSize(600, 240)

    def show_rows(self, rows):
        self.data = buckets(rows, time.time()) if rows else None
        self.hover = None if not self.data else self.hover
        self.update()

    def plot(self):
        return QRectF(self.LEFT, self.TOP, self.width() - self.LEFT - self.RIGHT,
                      self.height() - self.TOP - self.BOTTOM)

    def stamp(self, ts):
        start, step, counts = self.data
        span = step * len(counts)
        style = "%d %b %H:%M" if span > 86400 else "%H:%M" if step >= 60 else "%H:%M:%S"
        return time.strftime(style, time.localtime(ts))

    def column(self, p, rect, colour, rounded):
        radius = min(4, rect.width() / 2, rect.height()) if rounded else 0
        path = QPainterPath()
        path.moveTo(rect.bottomLeft())
        path.lineTo(rect.left(), rect.top() + radius)
        path.quadTo(rect.topLeft(), rect.topLeft() + QPointF(radius, 0))
        path.lineTo(rect.right() - radius, rect.top())
        path.quadTo(rect.topRight(), rect.topRight() + QPointF(0, radius))
        path.lineTo(rect.bottomRight())
        path.closeSubpath()
        p.fillPath(path, QColor(colour))

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        c, plot = theme.C, self.plot()
        muted = QColor(c["muted"])
        if not self.data:
            p.setPen(muted)
            p.drawText(self.rect(), Qt.AlignCenter, self.empty)
            return
        x = plot.left()
        for name, key in (("Normal", "ok_series"), ("Flagged", "flagged_series")):
            p.setPen(Qt.NoPen)
            p.setBrush(QColor(c[key]))
            p.drawRoundedRect(QRectF(x, 6, 10, 10), 2, 2)
            p.setPen(muted)
            width = p.fontMetrics().horizontalAdvance(name)
            p.drawText(QRectF(x + 16, 0, width + 4, 22), Qt.AlignVCenter, name)
            x += width + 36

        start, step, counts = self.data
        top = max(sum(n) for n in counts)
        tick = tick_step(top)
        top = tick * math.ceil(top / tick)
        for value in range(0, top + 1, tick):
            y = round(plot.bottom() - plot.height() * value / top) + 0.5
            p.setPen(QColor(c["axis" if value == 0 else "grid"]))
            p.drawLine(int(plot.left()), int(y), int(plot.right()), int(y))
            p.setPen(muted)
            p.drawText(QRectF(0, y - 10, self.LEFT - 8, 20),
                       Qt.AlignRight | Qt.AlignVCenter, str(value))

        slot = plot.width() / len(counts)
        width = max(min(24, slot - 2), 1)
        if self.hover is not None and self.hover < len(counts):
            p.fillRect(QRectF(plot.left() + slot * self.hover, plot.top(), slot,
                              plot.height()), QColor(c["hover"]))
        for i, (ok, flagged) in enumerate(counts):
            left, base = plot.left() + slot * i + (slot - width) / 2, plot.bottom()
            if ok:
                height = plot.height() * ok / top
                self.column(p, QRectF(left, base - height, width, height),
                            c["ok_series"], not flagged)
                base -= height + 2
            if flagged:    # at least 3 px, so that a single flagged reply stays visible
                height = max(plot.height() * flagged / top - (2 if ok else 0), 3)
                self.column(p, QRectF(left, base - height, width, height),
                            c["flagged_series"], True)

        p.setPen(muted)
        line = QRectF(plot.left(), plot.bottom() + 4, plot.width(), 20)
        p.drawText(line, Qt.AlignLeft | Qt.AlignVCenter, self.stamp(start))
        p.drawText(line, Qt.AlignRight | Qt.AlignVCenter, "Now")

    def mouseMoveEvent(self, event):
        plot, pos = self.plot(), event.position()
        self.hover = None
        if self.data and plot.contains(pos):
            start, step, counts = self.data
            i = self.hover = min(int((pos.x() - plot.left()) / plot.width() * len(counts)),
                                 len(counts) - 1)
            QToolTip.showText(event.globalPosition().toPoint(),
                f"{self.stamp(start + i * step)} – {self.stamp(start + (i + 1) * step)}\n"
                f"Normal: {counts[i][0]}\nFlagged: {counts[i][1]}", self)
        else:
            QToolTip.hideText()
        self.update()

    def leaveEvent(self, _event):
        self.hover = None
        self.update()

class BarList(QWidget):
    """Horizontal bars for one measure, largest first, with the value at each tip."""
    ROW, NAMES = 28, 180

    def __init__(self):
        super().__init__()
        self.items, self.show_value = [], str
        self.setMouseTracking(True)
        self.setMinimumHeight(self.ROW * 2)

    def show_items(self, items, show_value):
        """items: [(name, number)]"""
        self.items, self.show_value = items, show_value
        self.setMinimumHeight(self.ROW * max(len(items), 2))
        self.setAccessibleName("; ".join(f"{n}: {show_value(v)}" for n, v in items))
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        c, metrics = theme.C, p.fontMetrics()
        if not self.items:
            p.setPen(QColor(c["muted"]))
            p.drawText(self.rect(), Qt.AlignCenter, "Nothing recorded for this yet.")
            return
        room = max(metrics.horizontalAdvance(self.show_value(v)) for _, v in self.items) + 12
        full = max(self.width() - self.NAMES - room, 20)
        top = max(v for _, v in self.items) or 1
        for i, (name, value) in enumerate(self.items):
            y, width = i * self.ROW, max(full * value / top, 2)
            p.setPen(QColor(c["text"]))
            p.drawText(QRectF(0, y, self.NAMES - 12, self.ROW), Qt.AlignRight | Qt.AlignVCenter,
                       metrics.elidedText(name, Qt.ElideMiddle, self.NAMES - 12))
            radius = min(4, width / 2)
            bar = QPainterPath()
            bar.addRoundedRect(QRectF(self.NAMES, y + 6, width, self.ROW - 12), radius, radius)
            bar.addRect(QRectF(self.NAMES, y + 6, width / 2, self.ROW - 12))
            bar.setFillRule(Qt.WindingFill)
            p.fillPath(bar.simplified(), QColor(c["ok_series"]))   # one outline, no seam
            p.drawText(QRectF(self.NAMES + width + 8, y, room, self.ROW), Qt.AlignVCenter,
                       self.show_value(value))

    def mouseMoveEvent(self, event):
        i = int(event.position().y() // self.ROW)
        if 0 <= i < len(self.items):
            name, value = self.items[i]
            QToolTip.showText(event.globalPosition().toPoint(),
                              f"<span>{html.escape(name)}: {self.show_value(value)}</span>", self)
        else:
            QToolTip.hideText()
