"""History page: list of past point-in-time scans stored locally."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QAbstractItemView, QHBoxLayout, QHeaderView, QLineEdit,
                               QMessageBox, QPushButton, QTableWidget, QTableWidgetItem,
                               QVBoxLayout, QWidget)

from .. import pipeline, storage
from . import theme
from .widgets import label

STATUS_COLOR = {"done": theme.GOOD, "running": theme.SEVERITY["MEDIUM"],
                "failed": theme.SEVERITY["CRITICAL"], "cancelled": theme.MUTED}
STATUS_TEXT = {"done": "Finished", "running": "Running", "failed": "Failed",
               "cancelled": "Cancelled"}


def summary_of(scan, cfg):
    """Summary with grade; older scans are re-rated on the fly."""
    result = scan.get("result")
    if not result:
        return None
    if "grade" not in result.get("summary", {}):
        try:
            result = pipeline.refresh(result, cfg.get("business"))
        except Exception:
            return result.get("summary")
    return result["summary"]


class HistoryPage(QWidget):
    open_requested = Signal(str)   # scan id

    COLUMNS = ["Name", "Address", "Check type", "Checked on", "Status", "Grade",
               "Still to do"]

    def __init__(self, cfg, parent=None):
        super().__init__(parent)
        self.cfg = cfg
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 20)
        root.setSpacing(12)

        head = QHBoxLayout()
        head.addWidget(label("Scan history", "H1"))
        head.addStretch(1)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by name or address...")
        self.search.setClearButtonEnabled(True)
        self.search.setMaximumWidth(300)
        self.search.textChanged.connect(self._apply_filter)
        head.addWidget(self.search)
        root.addLayout(head)
        root.addWidget(label("Saved only on this computer. Double-click a check to open it. "
                             "Compare grades over time to see your progress.", "Muted"))

        self.table = QTableWidget(0, len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels(self.COLUMNS)
        self.table.verticalHeader().hide()
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table.doubleClicked.connect(lambda _i: self._open())
        root.addWidget(self.table, 1)

        row = QHBoxLayout()
        self.open_btn = QPushButton("Open")
        self.open_btn.clicked.connect(self._open)
        self.delete_btn = QPushButton("Delete")
        self.delete_btn.setObjectName("Danger")
        self.delete_btn.clicked.connect(self._delete)
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh)
        row.addWidget(self.open_btn)
        row.addWidget(self.delete_btn)
        row.addStretch(1)
        row.addWidget(refresh)
        root.addLayout(row)

    def refresh(self):
        scans = storage.list_all()
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(scans))
        for i, s in enumerate(scans):
            summary = summary_of(s, self.cfg)
            grade = summary.get("grade") if summary else None
            backend = (s["result"] or {}).get("backend", "") if s["result"] else ""
            values = [
                s["context"].get("asset_name") or "-",
                s["target"],
                self.cfg["profiles"].get(s["profile"], {}).get("label", s["profile"])
                + (" (sample)" if backend.startswith("demo") else ""),
                s["created_at"].replace("T", " "),
                STATUS_TEXT.get(s["status"], s["status"]),
                grade["grade"] if grade else "-",
                (f"{summary.get('open_findings', summary.get('findings', 0))} of "
                 f"{summary.get('findings', 0)}") if summary else "-",
            ]
            for j, v in enumerate(values):
                item = QTableWidgetItem(v)
                if j == 0:
                    item.setData(Qt.UserRole, s["id"])
                if j == 4:
                    item.setForeground(QColor(STATUS_COLOR.get(s["status"], theme.INK)))
                if j == 5 and grade:
                    item.setForeground(QColor(grade["colour"]))
                    f = item.font()
                    f.setBold(True)
                    item.setFont(f)
                self.table.setItem(i, j, item)
        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table.setSortingEnabled(True)
        self._apply_filter()

    def _apply_filter(self):
        q = self.search.text().strip().lower()
        for i in range(self.table.rowCount()):
            text = " ".join((self.table.item(i, c).text() if self.table.item(i, c) else "")
                            for c in (0, 1)).lower()
            self.table.setRowHidden(i, bool(q) and q not in text)

    def _selected_id(self):
        row = self.table.currentRow()
        if row < 0 or self.table.isRowHidden(row):
            return None
        item = self.table.item(row, 0)
        return item.data(Qt.UserRole) if item else None

    def _open(self):
        scan_id = self._selected_id()
        if scan_id:
            self.open_requested.emit(scan_id)

    def _delete(self):
        scan_id = self._selected_id()
        if not scan_id:
            return
        if QMessageBox.question(self, "Delete scan",
                                "Delete this scan from history? This cannot be undone.") \
                == QMessageBox.Yes:
            storage.delete(scan_id)
            self.refresh()
