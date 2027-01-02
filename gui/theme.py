"""Colours, style sheet and icon shared by every window. Follows Windows light/dark mode."""
import pathlib

from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPalette, QPen, QPixmap

LIGHT = {"page": "#f4f5f7", "surface": "#ffffff", "text": "#191919", "muted": "#666666",
         "border": "#dfe1e5", "grid": "#e7e7e7", "axis": "#c2c2c2", "hover": "#eceef1",
         "accent": "#1b64be", "accent_hover": "#1757ac", "selection": "#dbe9fb",
         "ok_series": "#257de0", "flagged_series": "#f47230"}
DARK = {"page": "#101010", "surface": "#191919", "text": "#efefef", "muted": "#9c9c9c",
        "border": "#333333", "grid": "#303030", "axis": "#474747", "hover": "#262626",
        "accent": "#2370cd", "accent_hover": "#257de0", "selection": "#1d3554",
        "ok_series": "#338ced", "flagged_series": "#e76624"}
STATUS = {"high": "#dc3c3d", "medium": "#fbb315", "low": "#8a8f98", "ok": "#0aac23"}

C = dict(LIGHT)   # the active colours; painting code reads them on every repaint

TICK = (pathlib.Path(__file__).parent / "tick.svg").as_posix()

STYLE = """
QWidget {{ font-family: "Segoe UI"; font-size: 13px; }}
QWidget#page, QSplitter, QMainWindow {{ background: {page}; }}
QScrollArea {{ background: {page}; border: none; }}
QFrame#sidebar {{ background: {surface}; border: none; border-right: 1px solid {border}; }}
QFrame#card {{ background: {surface}; border: 1px solid {border}; border-radius: 8px; }}
QFrame#log {{ background: {surface}; border: none; border-top: 1px solid {border}; }}
QLabel[role="brand"] {{ font-size: 17px; font-weight: 600; }}
QLabel[role="title"] {{ font-size: 22px; font-weight: 600; }}
QLabel[role="heading"] {{ font-size: 14px; font-weight: 600; }}
QLabel[role="value"] {{ font-size: 26px; font-weight: 600; }}
QLabel[role="name"] {{ font-size: 18px; font-weight: 600; }}
QLabel[role="muted"] {{ color: {muted}; }}
QPushButton {{ background: {surface}; border: 1px solid {border}; border-radius: 6px;
    padding: 6px 14px; }}
QPushButton:hover {{ background: {hover}; }}
QPushButton:focus {{ border-color: {accent}; }}
QPushButton:disabled {{ color: {muted}; background: {page}; }}
QPushButton[role="primary"] {{ background: {accent}; border-color: {accent};
    color: white; font-weight: 600; }}
QPushButton[role="primary"]:hover {{ background: {accent_hover}; }}
QPushButton[role="primary"]:focus {{ border-color: {text}; }}
QPushButton[role="primary"]:disabled {{ background: {hover}; border-color: {border};
    color: {muted}; }}
QPushButton[role="nav"] {{ border: 1px solid transparent; text-align: left;
    padding: 9px 12px; }}
QPushButton[role="nav"]:checked {{ background: {selection}; font-weight: 600; }}
QPushButton[role="nav"]:focus {{ border-color: {accent}; }}
QPushButton[role="section"] {{ border: none; border-bottom: 2px solid transparent;
    border-radius: 0; padding: 6px 10px; background: transparent; }}
QPushButton[role="section"]:checked {{ border-bottom-color: {accent}; font-weight: 600; }}
QPushButton[role="section"]:focus {{ background: {hover}; }}
QLineEdit {{ background: {surface}; border: 1px solid {border}; border-radius: 6px;
    padding: 6px 10px; }}
QLineEdit:focus {{ border-color: {accent}; }}
QTableWidget, QTextEdit {{ background: {surface}; border: 1px solid {border};
    border-radius: 8px; }}
QTableWidget::item {{ padding: 0 8px; border-bottom: 1px solid {grid}; }}
QTableWidget::item:selected {{ background: {selection}; color: {text}; }}
QHeaderView {{ background: {surface}; border: none; }}
QHeaderView::section {{ background: {surface}; color: {muted}; border: none;
    border-bottom: 1px solid {axis}; padding: 7px 11px; font-weight: 600; }}
QPlainTextEdit {{ background: {surface}; border: none; font-family: Consolas; }}
QProgressBar {{ background: {hover}; border: none; border-radius: 2px; }}
QProgressBar::chunk {{ background: {accent}; border-radius: 2px; }}
QCheckBox {{ spacing: 7px; }}
QCheckBox::indicator {{ width: 14px; height: 14px; border: 1px solid {muted};
    border-radius: 4px; background: {surface}; }}
QCheckBox::indicator:checked {{ background: {accent}; border-color: {accent};
    image: url("{tick}"); }}
QCheckBox::indicator:focus {{ border-color: {accent}; }}
QScrollBar {{ background: transparent; border: none; margin: 0; }}
QScrollBar:vertical {{ width: 10px; }}
QScrollBar:horizontal {{ height: 10px; }}
QScrollBar::handle {{ background: {axis}; border-radius: 3px; margin: 2px; }}
QScrollBar::handle:vertical {{ min-height: 30px; }}
QScrollBar::handle:horizontal {{ min-width: 30px; }}
QScrollBar::handle:hover {{ background: {muted}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
QSplitter::handle {{ background: {page}; }}
"""

def apply(app):
    """Style the application, and restyle it when Windows changes mode."""
    def restyle(*_):
        dark = app.styleHints().colorScheme() == Qt.ColorScheme.Dark
        C.update(DARK if dark else LIGHT)
        p = QPalette()
        for role, key in ((QPalette.Window, "page"), (QPalette.Base, "surface"),
                          (QPalette.AlternateBase, "page"), (QPalette.Button, "surface"),
                          (QPalette.ToolTipBase, "surface"), (QPalette.Text, "text"),
                          (QPalette.WindowText, "text"), (QPalette.ButtonText, "text"),
                          (QPalette.ToolTipText, "text"), (QPalette.Highlight, "accent"),
                          (QPalette.PlaceholderText, "muted")):
            p.setColor(role, QColor(C[key]))
        p.setColor(QPalette.HighlightedText, QColor("white"))
        for role in (QPalette.Text, QPalette.WindowText, QPalette.ButtonText):
            p.setColor(QPalette.Disabled, role, QColor(C["muted"]))
        app.setPalette(p)
        app.setStyleSheet(STYLE.format(**C, tick=TICK))

    app.setStyle("Fusion")
    app.setWindowIcon(icon())
    restyle()
    app.styleHints().colorSchemeChanged.connect(restyle)

def icon():
    """A blue shield with a tick, drawn here so that no image file is needed."""
    pixmap = QPixmap(64, 64)
    pixmap.fill(Qt.transparent)
    p = QPainter(pixmap)
    p.setRenderHint(QPainter.Antialiasing)
    shield = QPainterPath(QPointF(32, 4))
    shield.lineTo(56, 13)
    shield.lineTo(56, 31)
    shield.cubicTo(56, 46, 46, 55, 32, 61)
    shield.cubicTo(18, 55, 8, 46, 8, 31)
    shield.lineTo(8, 13)
    shield.closeSubpath()
    p.fillPath(shield, QColor("#257de0"))
    p.setPen(QPen(QColor("white"), 6, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    p.drawPolyline([QPointF(21, 32), QPointF(29, 40), QPointF(44, 24)])
    p.end()
    return QIcon(pixmap)
