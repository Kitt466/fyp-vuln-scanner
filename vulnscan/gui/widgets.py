"""Small shared widgets: cards, pills, the grade badge, issue cards and the glossary."""
import html

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QCheckBox, QDialog, QDialogButtonBox, QFrame, QHBoxLayout,
                               QLabel, QPushButton, QTextBrowser, QVBoxLayout)

from .. import explain, risk
from . import theme


def label(text="", name=None, wrap=False):
    lbl = QLabel(text)
    if name:
        lbl.setObjectName(name)
    lbl.setWordWrap(wrap)
    return lbl


def pill(text, colour):
    lbl = label(text, "Pill")
    lbl.setStyleSheet(f"background: {colour};")
    lbl.setSizePolicy(lbl.sizePolicy().horizontalPolicy(), lbl.sizePolicy().verticalPolicy())
    return lbl


class Card(QFrame):
    """Rounded panel with its own vertical layout."""

    def __init__(self, parent=None, spacing=10, margins=18):
        super().__init__(parent)
        self.setObjectName("Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(margins, margins, margins, margins)
        self.body.setSpacing(spacing)


class StatCard(Card):
    def __init__(self, caption, parent=None):
        super().__init__(parent, spacing=2, margins=12)
        self.num = label("-", "StatNum")
        self.body.addWidget(self.num)
        self.cap = label(caption, "StatLabel", wrap=True)
        self.body.addWidget(self.cap)

    def set(self, value, color=None):
        self.num.setText(str(value))
        self.num.setStyleSheet(f"color: {color};" if color else "")


class GradeBadge(QLabel):
    def __init__(self, parent=None):
        super().__init__("-", parent)
        self.setObjectName("Grade")
        self.setFixedSize(96, 96)
        self.setAlignment(Qt.AlignCenter)

    def set(self, grade, colour):
        self.setText(grade)
        self.setStyleSheet(f"background: {colour};")


class ChipRow(QHBoxLayout):
    def __init__(self):
        super().__init__()
        self.setSpacing(6)
        self.addStretch(1)

    def set_chips(self, chips):
        """chips: list of (text, warn: bool)."""
        while self.count() > 1:
            item = self.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        for i, (text, warn) in enumerate(chips):
            self.insertWidget(i, label(text, "ChipWarn" if warn else "Chip"))


def context_chips(ctx):
    from ..validation import answer_label
    chips = []
    if ctx.get("asset_name"):
        chips.append((ctx["asset_name"], False))
    chips.append(("Reachable from the internet" if ctx.get("internet_facing")
                  else "Internal only", bool(ctx.get("internet_facing"))))
    if ctx.get("customer_facing") == "yes":
        chips.append(("Used by customers", True))
    if ctx.get("purpose") == "learning":
        chips.append(("Learning mode", False))
        return chips
    records = ctx.get("personal_records", "none")
    chips.append((f"Personal data: {answer_label(ctx, 'personal_records')}",
                  records != "none"))
    return chips


class IssueCard(QFrame):
    """One finding in plain language, with a 'Done' tick box and expandable detail."""
    fixed_toggled = Signal(str, bool)

    def __init__(self, finding, parent=None):
        super().__init__(parent)
        self.setObjectName("Issue")
        f = finding
        m = f["mitigation"]
        colour = theme.PRIORITY.get(f["priority"], theme.MUTED)
        self.setStyleSheet(f"QFrame#Issue {{ border-left: 5px solid {colour}; }}")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(4)

        top = QHBoxLayout()
        self.done = QCheckBox("Done")
        self.done.setChecked(bool(f.get("fixed")))
        self.done.setToolTip("Tick when this has been fixed. Run a new check to confirm.")
        self.done.toggled.connect(lambda on: self.fixed_toggled.emit(f["uid"], on))
        top.addWidget(self.done)
        top.addSpacing(6)
        title = label(m["plain_title"], "H3", wrap=True)
        top.addWidget(title, 1)
        top.addWidget(pill(f"Risk: {f['rating']}", theme.RATING.get(f["rating"], theme.MUTED)))
        lay.addLayout(top)

        lay.addWidget(label(m["summary"], wrap=True))
        meta = label(f"{explain.WHO_TEXT[m['who']]}  ·  {explain.EFFORT_TEXT[m['effort']]}"
                     f"  ·  {f['location']}", "Hint", wrap=True)
        lay.addWidget(meta)

        self.more = QPushButton("Show details ▾")
        self.more.setObjectName("Link")
        self.more.setCursor(Qt.PointingHandCursor)
        self.more.clicked.connect(self._toggle)
        lay.addWidget(self.more, 0, Qt.AlignLeft)

        e = html.escape
        steps = "".join(f"<li style='margin-bottom:3px'>{e(s)}</li>" for s in m["steps"])
        o = f["owasp"]
        from ..reports import source_text
        self.detail = QLabel(
            f"<p><b>What we found:</b> {e(m['what_it_means'])}</p>"
            f"<p><b>Why it matters to you:</b> {e(m['business_impact'])}</p>"
            f"<p><b>What to do:</b></p><ol style='margin-top:0'>{steps}</ol>"
            f"<p style='color:{theme.MUTED}'>How likely: {e(o['likelihood_level'].capitalize())}"
            f" · How bad: {e(o['impact_level'].capitalize())} · {e(source_text(m))}</p>")
        self.detail.setWordWrap(True)
        self.detail.setTextFormat(Qt.RichText)
        self.detail.hide()
        lay.addWidget(self.detail)
        self.setOpacityFixed(bool(f.get("fixed")))
        self.done.toggled.connect(self.setOpacityFixed)

    def setOpacityFixed(self, fixed):
        self.setProperty("fixed", fixed)
        colour = theme.GOOD if fixed else theme.INK
        self.done.setStyleSheet(f"color: {colour}; font-weight: {'700' if fixed else '400'};")

    def _toggle(self):
        show = not self.detail.isVisible()
        self.detail.setVisible(show)
        self.more.setText("Hide details ▴" if show else "Show details ▾")


class GlossaryDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("What do these words mean?")
        self.resize(640, 560)
        lay = QVBoxLayout(self)
        browser = QTextBrowser()
        e = html.escape
        rows = "".join(f"<p><b>{e(k)}</b><br>{e(v)}</p>" for k, v in explain.GLOSSARY.items())
        ratings = "".join(
            f"<p><b style='color:{theme.RATING[r]}'>{r}</b>: {e(explain.RATING_TEXT[r])}</p>"
            for r in risk.RATINGS)
        browser.setHtml(f"<h3>Risk ratings</h3>{ratings}<h3>Words used in this app</h3>{rows}")
        lay.addWidget(browser)
        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.rejected.connect(self.reject)
        lay.addWidget(buttons)
