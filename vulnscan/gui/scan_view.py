"""Scan page: live progress, then the results (FR-18, NFR-04, NFR-06).

Results open on a report card (grade, plain summary) and the action plan,
written for non-technical owners. Business case, technical details, coverage
and the scan log are in further tabs.
"""
import datetime
import html
import os
import re

from PySide6.QtCore import (QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt,
                            Signal)
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QFileDialog, QHBoxLayout,
                               QHeaderView, QLineEdit, QMessageBox, QPlainTextEdit,
                               QProgressBar, QPushButton, QScrollArea, QSplitter,
                               QStackedWidget, QTableView, QTableWidget, QTableWidgetItem,
                               QTabWidget, QTextBrowser, QVBoxLayout, QWidget)

from .. import explain, reports, risk
from ..pipeline import CONFIDENCE_ORDER, coverage_rows, flat_findings
from . import theme
from .widgets import (Card, ChipRow, GlossaryDialog, GradeBadge, IssueCard, StatCard,
                      context_chips, label)

STAGES = [("scan", "Find services"), ("cve", "Look up known flaws"),
          ("web", "Check website"), ("risk", "Rate the risks"),
          ("mitigation", "Write advice")]
STAGE_KEYS = ["scan", "parse", "cve", "web", "risk", "mitigation", "done"]
STAGE_MAP = {"parse": "scan"}
STAGE_TEXT = {"scan": "Looking for services on the system...",
              "parse": "Looking for services on the system...",
              "cve": "Looking up known security flaws...",
              "web": "Checking the website's security settings...",
              "risk": "Rating each problem for your business...",
              "mitigation": "Writing plain-language advice...", "done": "Done"}


# --------------------------------------------------------------------------
# Technical findings table
# --------------------------------------------------------------------------
class FindingsModel(QAbstractTableModel):
    COLUMNS = ["Urgency", "Risk", "Likelihood", "Impact", "CVSS", "Confidence", "ID",
               "Where", "Issue"]
    SORT_ROLE = Qt.UserRole + 1
    FINDING_ROLE = Qt.UserRole + 2

    def __init__(self, parent=None):
        super().__init__(parent)
        self.rows = []

    def set_rows(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return self.COLUMNS[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        f = self.rows[index.row()]
        col = self.COLUMNS[index.column()]
        o = f["owasp"]
        if role == self.FINDING_ROLE:
            return f
        if role == Qt.DisplayRole:
            return {
                "Urgency": f["urgency"] + (" ✓" if f.get("fixed") else ""),
                "Risk": f["rating"],
                "Likelihood": f"{o['likelihood']} {o['likelihood_level'].capitalize()}",
                "Impact": f"{o['impact']} {o['impact_level'].capitalize()}",
                "CVSS": reports._cvss_label(f),
                "Confidence": f.get("confidence", "") + (
                    " *" if f.get("match_method") == "keyword" else ""),
                "ID": f["id"] + (" (KEV)" if f.get("kev") else ""),
                "Where": f["location"],
                "Issue": f["mitigation"]["plain_title"],
            }[col]
        if role == self.SORT_ROLE:
            if col in ("Urgency", "Risk"):
                return risk.finding_key(f)[0] * 100 - float(f["risk_score"])
            if col == "Likelihood":
                return float(o["likelihood"])
            if col == "Impact":
                return float(o["impact"])
            if col == "CVSS":
                return float(f.get("cvss") or 0)
            if col == "Confidence":
                c = f.get("confidence")
                return CONFIDENCE_ORDER.index(c) if c in CONFIDENCE_ORDER else 9
            return self.data(index, Qt.DisplayRole)
        if role == Qt.ForegroundRole:
            if col in ("Urgency", "Risk"):
                return QColor(theme.RATING.get(f["rating"], theme.INK))
            if col == "CVSS" and f.get("kind") == "cve":
                return QColor(theme.SEVERITY.get(f.get("severity"), theme.INK))
            if col == "Confidence":
                return QColor(theme.CONFIDENCE.get(f.get("confidence"), theme.INK))
        if role == Qt.FontRole and col in ("Urgency", "Risk", "ID"):
            font = QFont()
            font.setBold(col != "ID")
            return font
        if role == Qt.ToolTipRole and col == "Confidence" and f.get("match_method") == "keyword":
            return "* Matched by keyword search, not exact product/version (lower confidence)"
        return None


class FindingsFilter(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.rating = "ALL"
        self.text = ""
        self.setSortRole(FindingsModel.SORT_ROLE)

    def set_rating(self, rating):
        self.rating = rating
        self.invalidateFilter()

    def set_text(self, text):
        self.text = text.strip().lower()
        self.invalidateFilter()

    def filterAcceptsRow(self, row, parent):
        f = self.sourceModel().rows[row]
        if self.rating != "ALL" and f["rating"] != self.rating:
            return False
        if self.text:
            hay = " ".join(str(f.get(k, "")) for k in
                           ("id", "location", "service", "product", "version", "description"))
            hay += " " + f["mitigation"]["plain_title"]
            return self.text in hay.lower()
        return True


# --------------------------------------------------------------------------
# Scan page
# --------------------------------------------------------------------------
class ScanPage(QWidget):
    cancel_requested = Signal()
    new_scan_requested = Signal()
    retry_requested = Signal()
    fixed_toggled = Signal(str, bool)
    status_message = Signal(str)

    def __init__(self, cfg, parent=None):
        super().__init__(parent)
        self.cfg = cfg
        self.scan = None
        self.log = []
        self.plan_status = None

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 20, 28, 16)
        root.setSpacing(8)
        head = QHBoxLayout()
        self.title = label("No scan selected", "H1")
        self.title.setTextInteractionFlags(Qt.TextSelectableByMouse)
        head.addWidget(self.title, 1)
        glossary = QPushButton("? What do these words mean")
        glossary.setObjectName("Link")
        glossary.setCursor(Qt.PointingHandCursor)
        glossary.clicked.connect(lambda: GlossaryDialog(self).exec())
        head.addWidget(glossary)
        root.addLayout(head)
        self.meta = label("Start a new check or open one from History.", "Muted", wrap=True)
        root.addWidget(self.meta)
        self.chips = ChipRow()
        root.addLayout(self.chips)
        self.sample_banner = label("SAMPLE DATA: this is a made-up example for practice, "
                                   "not a real check.", "Sample")
        self.sample_banner.hide()
        root.addWidget(self.sample_banner)

        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)
        self.stack.addWidget(QWidget())               # 0: empty
        self.stack.addWidget(self._build_progress())  # 1: live progress
        self.stack.addWidget(self._build_results())   # 2: results
        self.stack.addWidget(self._build_failed())    # 3: failed / cancelled

    # ------------------------------------------------------------------ build
    def _build_progress(self):
        card = Card()
        top = QHBoxLayout()
        self.stage_label = label("Starting...", "H2")
        self.pct_label = label("0%", "Muted")
        top.addWidget(self.stage_label)
        top.addStretch(1)
        top.addWidget(self.pct_label)
        card.body.addLayout(top)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setFixedHeight(12)
        card.body.addWidget(self.bar)
        stages = QHBoxLayout()
        self.stage_labels = {}
        for i, (key, text) in enumerate(STAGES, 1):
            lbl = label(f"{i}. {text}", "Stage")
            stages.addWidget(lbl, 1)
            self.stage_labels[key] = lbl
        card.body.addLayout(stages)
        card.body.addWidget(label("You can leave this window open and do something else. "
                                  "A Standard check usually takes 5-10 minutes.", "Hint",
                                  wrap=True))
        self.console = QPlainTextEdit()
        self.console.setObjectName("Console")
        self.console.setReadOnly(True)
        self.console.setMaximumBlockCount(500)
        card.body.addWidget(self.console, 1)
        row = QHBoxLayout()
        row.addStretch(1)
        self.cancel_btn = QPushButton("Cancel check")
        self.cancel_btn.setObjectName("Danger")
        self.cancel_btn.clicked.connect(self._confirm_cancel)
        row.addWidget(self.cancel_btn)
        card.body.addLayout(row)
        return card

    def _build_results(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)

        # ---- report card ----
        card = Card(spacing=6, margins=16)
        row = QHBoxLayout()
        row.setSpacing(18)
        self.grade = GradeBadge()
        row.addWidget(self.grade, 0, Qt.AlignTop)
        col = QVBoxLayout()
        self.headline = label("", "Headline")
        self.plain = label("", wrap=True)
        self.grade_note = label("", "Hint", wrap=True)
        col.addWidget(self.headline)
        col.addWidget(self.plain)
        col.addWidget(self.grade_note)
        row.addLayout(col, 1)
        card.body.addLayout(row)
        tiles = QHBoxLayout()
        self.tiles = {}
        for prio in risk.PRIORITY_ORDER:
            t = StatCard(risk.URGENCY[prio][0])
            t.setStyleSheet(f"QFrame#Card {{ border-top: 4px solid {theme.PRIORITY[prio]}; }}")
            tiles.addWidget(t, 1)
            self.tiles[prio] = t
        card.body.addLayout(tiles)
        lay.addWidget(card)

        # ---- actions ----
        bar = QHBoxLayout()
        self.btn_pdf = QPushButton("Save report (PDF)")
        self.btn_pdf.setObjectName("Primary")
        self.btn_html = QPushButton("Save as web page")
        self.btn_json = QPushButton("Export data (JSON)")
        for b, kind in ((self.btn_pdf, "pdf"), (self.btn_html, "html"), (self.btn_json, "json")):
            b.clicked.connect(lambda _=False, k=kind: self._export(k))
        self.btn_retry = QPushButton("Ask AI again")
        self.btn_retry.setToolTip("Ask Gemini for plain-language advice on findings that only "
                                  "have built-in guidance. No new check needed.")
        self.btn_retry.clicked.connect(self.retry_requested.emit)
        self.btn_retry.hide()
        bar.addWidget(self.btn_pdf)
        bar.addWidget(self.btn_html)
        bar.addWidget(self.btn_json)
        bar.addStretch(1)
        bar.addWidget(self.btn_retry)
        lay.addLayout(bar)
        lay.addWidget(label("Reports list weaknesses in your systems. Keep them somewhere "
                            "private and share only with people who need them.", "Notice",
                            wrap=True))                                   # NFR-10

        # ---- tabs ----
        self.tabs = QTabWidget()
        self.plan_area = QScrollArea()
        self.plan_area.setWidgetResizable(True)
        self.tabs.addTab(self.plan_area, "Your action plan")
        self.business = QTextBrowser()
        self.business.setOpenExternalLinks(True)
        self.tabs.addTab(self.business, "Business case")
        self.tabs.addTab(self._build_technical(), "Technical details")
        self.coverage = QTableWidget(0, 5)
        self.coverage.setHorizontalHeaderLabels(["Where", "What", "Program / address",
                                                 "Result", "Issues"])
        self.coverage.verticalHeader().hide()
        self.coverage.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.coverage.setSelectionBehavior(QAbstractItemView.SelectRows)
        cov = QWidget()
        cl = QVBoxLayout(cov)
        cl.setContentsMargins(8, 8, 8, 8)
        self.banner = label("", "Banner", wrap=True)                       # NFR-06
        cl.addWidget(self.banner)
        cl.addWidget(self.coverage, 1)
        cl.addWidget(label("Not covered by this check: " + " ".join(reports.NOT_COVERED),
                           "Hint", wrap=True))
        self.tabs.addTab(cov, "What we checked")
        self.log_view = QPlainTextEdit()
        self.log_view.setObjectName("Console")
        self.log_view.setReadOnly(True)
        self.tabs.addTab(self.log_view, "Check log")
        lay.addWidget(self.tabs, 1)
        return w

    def _build_technical(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(8, 8, 8, 8)
        bar = QHBoxLayout()
        self.rating_filter = QComboBox()
        self.rating_filter.addItem("All risk levels", "ALL")
        for r in risk.RATINGS:
            self.rating_filter.addItem(r, r)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search ID, address, program...")
        self.search.setClearButtonEnabled(True)
        bar.addWidget(self.rating_filter)
        bar.addWidget(self.search, 1)
        lay.addLayout(bar)
        self.model = FindingsModel(self)
        self.proxy = FindingsFilter(self)
        self.proxy.setSourceModel(self.model)
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.setWordWrap(False)
        hh = self.table.horizontalHeader()
        for i in range(len(FindingsModel.COLUMNS) - 1):
            hh.setSectionResizeMode(i, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(len(FindingsModel.COLUMNS) - 1, QHeaderView.Stretch)
        self.table.selectionModel().currentRowChanged.connect(self._show_detail)
        self.rating_filter.currentIndexChanged.connect(
            lambda: self.proxy.set_rating(self.rating_filter.currentData()))
        self.search.textChanged.connect(self.proxy.set_text)
        self.detail = QTextBrowser()
        self.detail.setOpenExternalLinks(True)
        split = QSplitter(Qt.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        split.setChildrenCollapsible(False)
        lay.addWidget(split, 1)
        return w

    def _build_failed(self):
        card = Card()
        self.fail_title = label("Check failed", "H2")
        self.fail_msg = label("", "Error", wrap=True)
        self.fail_msg.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.fail_log = QPlainTextEdit()
        self.fail_log.setObjectName("Console")
        self.fail_log.setReadOnly(True)
        again = QPushButton("Start a new check")
        again.clicked.connect(self.new_scan_requested.emit)
        card.body.addWidget(self.fail_title)
        card.body.addWidget(self.fail_msg)
        card.body.addWidget(self.fail_log, 1)
        row = QHBoxLayout()
        row.addWidget(again)
        row.addStretch(1)
        card.body.addLayout(row)
        return card

    # ------------------------------------------------------------- header
    def _set_header(self, scan):
        profile = self.cfg["profiles"].get(scan["profile"], {})
        ctx = (scan.get("result") or {}).get("context") or scan["context"]
        self.title.setText(ctx.get("asset_name") or scan["target"])
        parts = [scan["target"], profile.get("label", scan["profile"]),
                 f"started {scan['created_at'].replace('T', ' ')}"]
        if scan.get("finished_at"):
            parts.append(f"finished {scan['finished_at'].replace('T', ' ')}")
        self.meta.setText("  ·  ".join(parts))
        result = scan.get("result") or {}
        chips = context_chips(ctx)
        for host in result.get("hosts", []):
            if host.get("os"):
                chips.append((f"OS: {host['os']}", False))
        self.chips.set_chips(chips)
        backend = scan.get("backend") or result.get("backend") or ""
        self.sample_banner.setVisible(backend.startswith("demo"))

    # ------------------------------------------------------------- live
    def start_live(self, scan):
        self.scan = scan
        self.log = []
        self._set_header(scan)
        self.console.clear()
        self.bar.setValue(0)
        self.pct_label.setText("0%")
        self.stage_label.setText("Starting...")
        self.cancel_btn.setEnabled(True)
        self.cancel_btn.setText("Cancel check")
        for lbl in self.stage_labels.values():
            self._restyle(lbl, "Stage")
        self.stack.setCurrentIndex(1)

    @staticmethod
    def _restyle(widget, name):
        if widget.objectName() != name:
            widget.setObjectName(name)
            widget.style().unpolish(widget)
            widget.style().polish(widget)

    def on_progress(self, stage, pct, msg):
        if msg:
            ts = datetime.datetime.now().isoformat(timespec="seconds")
            self.log.append({"t": ts, "msg": msg})
            self.console.appendPlainText(f"{ts[11:]}  {msg}")
        self.bar.setValue(pct)
        self.pct_label.setText(f"{pct}%")
        self.stage_label.setText(STAGE_TEXT.get(stage, stage))
        stage = STAGE_MAP.get(stage, stage)
        order = [k for k, _ in STAGES] + ["done"]
        idx = order.index(stage) if stage in order else -1
        for i, (key, _) in enumerate(STAGES):
            name = "StageDone" if idx > i else "StageActive" if idx == i else "Stage"
            self._restyle(self.stage_labels[key], name)

    def _confirm_cancel(self):
        if QMessageBox.question(self, "Cancel check", "Stop this check? Nothing will be "
                                "saved.") == QMessageBox.Yes:
            self.cancel_btn.setEnabled(False)
            self.cancel_btn.setText("Cancelling...")
            self.cancel_requested.emit()

    # ------------------------------------------------------------- results
    def show_scan(self, scan, keep_tab=False):
        """Display a stored scan record (done, failed or cancelled)."""
        self.scan = scan
        self._set_header(scan)
        if scan["status"] != "done" or not scan.get("result"):
            self.fail_title.setText("Check cancelled" if scan["status"] == "cancelled"
                                    else "The check could not finish")
            self.fail_msg.setText(scan.get("error") or "No result was produced.")
            self.fail_log.setPlainText(self._log_text(scan.get("log", [])))
            self.stack.setCurrentIndex(3)
            return

        r = scan["result"]
        s = r["summary"]
        g = s["grade"]
        self.grade.set(g["grade"], g["colour"])
        self.headline.setText(g["headline"])
        self.plain.setText(reports.plain_summary(scan))
        self.grade_note.setText(g["note"])
        self.grade_note.setVisible(bool(g["note"]))
        for prio, tile in self.tiles.items():
            tile.set(s["by_priority"].get(prio, 0),
                     theme.PRIORITY[prio] if s["by_priority"].get(prio) else theme.MUTED)

        findings = flat_findings(r)
        self._fill_plan(findings)
        self.business.setHtml(self._business_html(r))
        self.tabs.setTabText(self.tabs.indexOf(self.business),
                             "How serious" if r["business"].get("mode") == "learning"
                             else "Business case")
        missing = sum(1 for f in findings if f["mitigation"].get("source") != "ai")
        self.btn_retry.setVisible(not r.get("backend", "").startswith("demo") and missing > 0
                                  and bool(self.cfg["gemini"].get("api_key")))
        self.set_retry_busy(False, missing)

        self.rating_filter.setCurrentIndex(0)
        self.search.clear()
        self.model.set_rows(findings)
        self.table.sortByColumn(0, Qt.AscendingOrder)     # priority order (NFR-04)
        if self.proxy.rowCount():
            first = self.proxy.index(0, 0)
            self.table.setCurrentIndex(first)
            self._show_detail(first)
        else:
            self.detail.setHtml(f"<p style='color:{theme.MUTED}'>No problems found in the "
                                "parts we could check.</p>")
        self._fill_coverage(r)
        self.log_view.setPlainText(self._log_text(scan.get("log", [])))
        if not keep_tab:
            self.tabs.setCurrentIndex(0)
        self.stack.setCurrentIndex(2)

    def refresh_after_fix(self, scan):
        """Update totals after a 'Done' tick without rebuilding the action plan."""
        self.scan = scan
        r = scan["result"]
        self.plain.setText(reports.plain_summary(scan))
        self.business.setHtml(self._business_html(r))
        findings = flat_findings(r)
        self.model.set_rows(findings)
        done = sum(1 for f in findings if f.get("fixed"))
        if self.plan_status is not None:
            self.plan_status.setText(f"{done} of {len(findings)} done. Tick each item when "
                                     f"it's fixed, then run a new check to confirm.")

    def _fill_plan(self, findings):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(12, 12, 12, 12)
        lay.setSpacing(8)
        self.plan_status = None
        if not findings:
            lay.addWidget(label("Nothing to fix in the parts we could check. Keep your "
                                "software up to date and check again in a few months.",
                                "Muted", wrap=True))
        else:
            done = sum(1 for f in findings if f.get("fixed"))
            self.plan_status = label(f"{done} of {len(findings)} done. Tick each item when "
                                     f"it's fixed, then run a new check to confirm.", "Muted",
                                     wrap=True)
            lay.addWidget(self.plan_status)
        for prio in risk.PRIORITY_ORDER:
            group = [f for f in findings if f["priority"] == prio]
            if not group:
                continue
            name, hint = risk.URGENCY[prio]
            head = label(f"{name}  ({len(group)})", "H2")
            head.setStyleSheet(f"color: {theme.PRIORITY[prio]};")
            lay.addWidget(head)
            lay.addWidget(label(hint, "Hint"))
            for f in group:
                card = IssueCard(f)
                card.fixed_toggled.connect(self.fixed_toggled.emit)
                lay.addWidget(card)
        lay.addStretch(1)
        self.plan_area.setWidget(w)

    def _business_html(self, r):
        e = html.escape
        blk = reports.business_blocks(r)
        cell = f"style='padding:10px;border:1px solid {theme.LINE}'"
        tiles = "".join(f"<td {cell}><span style='font-size:16pt'><b>{e(v)}</b></span><br>"
                        f"{e(c)}</td>" for v, c in blk["tiles"])
        out = [f"<div style='font-size:10.5pt'><h3>{e(blk['title'])}</h3>"]
        if tiles:
            out.append(f"<table cellspacing='0' style='width:100%'><tr>{tiles}</tr></table>")
        out += [f"<p>{e(x)}</p>" for x in blk["sentences"]]
        if blk["table"]:
            head, rows = blk["table"]
            out.append("<h3>Best-value fixes</h3><p style='color:%s'>The fixes that remove "
                       "the most risk for each hour of work.</p>" % theme.MUTED)
            out.append(f"<table cellspacing='0' cellpadding='6' style='width:100%' border='1'>"
                       f"<tr style='background:{theme.PANEL_2}'>"
                       + "".join(f"<th align='left'>{e(h)}</th>" for h in head) + "</tr>")
            out += ["<tr>" + "".join(f"<td>{e(c)}</td>" for c in row) + "</tr>"
                    for row in rows]
            out.append("</table>")
            out.append(f"<p style='color:{theme.MUTED}'>{e(blk['table_note'])}</p>")
        out.append(f"<p style='color:{theme.MUTED}'><b>Where these numbers come from.</b> "
                   "Estimates built from published data and your answers, to help you "
                   "decide what to fix first. They are not predictions. No private or "
                   "financial details are needed.</p><ul style='color:%s'>" % theme.MUTED)
        out += [f"<li>{e(a)}</li>" for a in blk["method"]]
        out.append(f"</ul><p style='color:{theme.MUTED}'><b>Sources</b></p>"
                   f"<ul style='color:{theme.MUTED}'>")
        out += [f"<li>{e(a)}</li>" for a in blk["sources"]]
        out.append("</ul></div>")
        return "".join(out)

    def set_retry_busy(self, busy, missing=None):
        self.btn_retry.setEnabled(not busy)
        for b in (self.btn_pdf, self.btn_html, self.btn_json):
            b.setEnabled(not busy)
        if busy:
            self.btn_retry.setText("Asking AI...")
        else:
            self.btn_retry.setText(f"Ask AI again ({missing})" if missing else "Ask AI again")

    @staticmethod
    def _log_text(log):
        return "\n".join(f"{l['t'][11:]}  {l['msg']}" for l in log)

    def _fill_coverage(self, result):
        s = result["summary"]
        total = s["open_ports"] + s["web_endpoints"]
        if not s["complete"]:
            self.banner.setText(f"{s['not_assessed']} of {total} part(s) could not be checked, "
                                "so finding nothing there does NOT mean they are safe. The "
                                "reasons are listed below.")
            self.banner.show()
        else:
            self.banner.hide()
        rows = coverage_rows(result)
        self.coverage.setRowCount(len(rows))
        for i, c in enumerate(rows):
            status = "Checked" if c["assessed"] else f"Not checked: {c['reason']}"
            values = [f"{c['host']}:{c['port']}", c["service"],
                      (c["product"] + " " + c["version"]).strip() or "-", status,
                      str(c["cves"]) if c["assessed"] else "-"]
            for j, v in enumerate(values):
                item = QTableWidgetItem(v)
                if j == 3:
                    item.setForeground(QColor(theme.GOOD if c["assessed"]
                                              else theme.SEVERITY["HIGH"]))
                self.coverage.setItem(i, j, item)
        self.coverage.resizeColumnsToContents()
        self.coverage.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)

    def _show_detail(self, current, _previous=None):
        if not current.isValid():
            return
        f = self.proxy.data(current, FindingsModel.FINDING_ROLE)
        if not f:
            return
        e = html.escape
        o = f["owasp"]
        m = f["mitigation"]
        lik = ", ".join(f"{lab} {o['likelihood_factors'][k]}"
                        for k, lab, _ in risk.LIKELIHOOD_FACTORS)
        tech = ", ".join(f"{lab} {o['technical_factors'][k]}" for k, lab in risk.TECH_FACTORS)
        biz = risk.business_text(o)
        rows = [("Location", f["location"])]
        if f["kind"] == "cve":
            rows += [("Software", reports._service_label(f)),
                     ("CVSS", reports._cvss_label(f) + " " + f.get("cvss_vector", "")),
                     ("Known exploited (CISA KEV)", "Yes" if f.get("kev") else "No"),
                     ("EPSS (FIRST)", f"{f['epss']:.1%} chance of exploitation in 30 days"
                      if f.get("epss") is not None else "Not available"),
                     ("Match", f"{f.get('match_method', '')}, confidence {f.get('confidence')}")]
        else:
            rows.append(("Evidence", " | ".join(f.get("evidence", []))))
        rows += [("Description", f.get("description", "")),
                 ("OWASP rating", f"{f['rating']}: likelihood {o['likelihood']} "
                                  f"({o['likelihood_level']}), impact {o['impact']} "
                                  f"({o['impact_level']})"),
                 ("Likelihood factors", lik), ("Technical impact", tech),
                 ("Business impact", biz), ("OWASP Top 10", f.get("owasp_top10", "")),
                 ("NIST CSF 2.0", f"{f.get('csf', '')}: "
                                  f"{risk.CSF.get(f.get('csf'), ('', ''))[1]}"),
                 ("Advice source", reports.source_text(m))]
        refs = "<br>".join(f"<a href='{e(x)}'>{e(x)}</a>" for x in m["references"])
        body = "".join(f"<tr><td style='color:{theme.MUTED};padding-right:12px' valign='top'>"
                       f"{e(a)}</td><td>{e(v)}</td></tr>" for a, v in rows)
        self.detail.setHtml(f"<p style='font-size:12pt'><b>{e(f['id'])}</b> "
                            f"<b style='color:{theme.RATING[f['rating']]}'>{e(f['rating'])}"
                            f"</b> &nbsp;{e(m['plain_title'])}</p><table>{body}<tr><td style='"
                            f"color:{theme.MUTED}' valign='top'>References</td><td>{refs}</td>"
                            f"</tr></table>")

    # ------------------------------------------------------------- export
    def _export(self, kind):
        if not self.scan or not self.scan.get("result"):
            return
        profile = self.cfg["profiles"].get(self.scan["profile"], {})
        name = reports.asset_label(self.scan)
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "report"
        stamp = (self.scan.get("finished_at") or self.scan["created_at"])[:10]
        default = os.path.join(os.path.expanduser("~"),
                               f"Security-report-{safe}-{stamp}.{kind}")
        filters = {"pdf": "PDF report (*.pdf)", "html": "Web page (*.html)",
                   "json": "JSON data (*.json)"}
        path, _ = QFileDialog.getSaveFileName(self, "Save report", default, filters[kind])
        if not path:
            return
        if not path.lower().endswith("." + kind):
            path += "." + kind
        try:
            if kind == "pdf":
                reports.write_pdf(self.scan, profile, path)
            elif kind == "html":
                reports.write_html(self.scan, profile, path)
            else:
                reports.write_json(self.scan, path)
        except Exception as exc:
            QMessageBox.critical(self, "Could not save", f"The report could not be saved:\n{exc}")
            return
        self.status_message.emit(f"Saved to {path}")
