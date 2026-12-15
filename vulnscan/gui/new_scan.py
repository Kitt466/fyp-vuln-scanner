"""Guided 'New check' wizard for non-technical users (FR-01, FR-02, FR-13).

Step 1  What do you want to check?   (website or device, address, who it is for, permission)
Step 2  About this system             (plain-language questions -> OWASP factors;
                                       learning mode asks only about exposure)
Step 3  Ringgit (optional)            (off by default; incident cost -> ROSI in RM;
                                       skipped in learning mode)
Step 4  How thorough?                 (check type, then Start)

No private or financial details are required: without them the business case is
shown in percentages.
"""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QButtonGroup, QCheckBox, QComboBox, QDoubleSpinBox, QFrame,
                               QGridLayout, QHBoxLayout, QLineEdit, QPushButton, QRadioButton,
                               QScrollArea, QStackedWidget, QVBoxLayout, QWidget)

from ..config import is_admin
from ..samples import SCENARIOS
from ..validation import (BUSINESS_ONLY, PURPOSES, QUESTIONS, answer_label, clean_context,
                          parse_target)
from .widgets import Card, label

STEPS = ["What to check", "About it", "Ringgit (optional)", "How thorough"]
MONEY_STEP = 2


class ChoiceCard(QFrame):
    clicked = Signal()

    def __init__(self, title, subtitle, parent=None):
        super().__init__(parent)
        self.setObjectName("Choice")
        self.setCursor(Qt.PointingHandCursor)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.addWidget(label(title, "H2"))
        lay.addWidget(label(subtitle, "Hint", wrap=True))

    def mousePressEvent(self, event):
        self.clicked.emit()
        super().mousePressEvent(event)

    def set_on(self, on):
        self.setObjectName("ChoiceOn" if on else "Choice")
        self.style().unpolish(self)
        self.style().polish(self)


def _scroll(widget):
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setWidget(widget)
    return area


class NewScanPage(QWidget):
    start_requested = Signal(str, str, dict, str)   # target, profile, context, backend
    backend_changed = Signal(str)

    def __init__(self, cfg, parent=None):
        super().__init__(parent)
        self.cfg = cfg
        self.kind = "web"           # "web" or "device"
        self.purpose = "business"   # "business" or "learning"
        self.busy = False
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 22, 28, 18)
        root.setSpacing(10)

        root.addWidget(label("New scan", "H1"))
        root.addWidget(label("Detect open ports and services or check a website, match them to "
                             "known vulnerabilities (CVEs), and rank the findings by how much "
                             "they matter to you.", "Muted", wrap=True))
        steps = QHBoxLayout()
        self.step_labels, self.step_seps = [], []
        for i, name in enumerate(STEPS, 1):
            lbl = label(name, "Step")
            self.step_labels.append(lbl)
            steps.addWidget(lbl)
            sep = label("›", "Hint")
            self.step_seps.append(sep)
            steps.addWidget(sep)
            sep.setVisible(i < len(STEPS))
        steps.addStretch(1)
        root.addLayout(steps)

        self.stack = QStackedWidget()
        self.stack.addWidget(_scroll(self._step_target()))
        self.stack.addWidget(_scroll(self._step_about()))
        self.stack.addWidget(_scroll(self._step_money()))
        self.stack.addWidget(_scroll(self._step_profile()))
        root.addWidget(self.stack, 1)

        self.error = label("", "Error", wrap=True)
        self.error.hide()
        root.addWidget(self.error)
        nav = QHBoxLayout()
        self.back_btn = QPushButton("‹ Back")
        self.back_btn.clicked.connect(self._back)
        self.next_btn = QPushButton("Next ›")
        self.next_btn.setObjectName("Primary")
        self.next_btn.setCursor(Qt.PointingHandCursor)
        self.next_btn.clicked.connect(self._next)
        nav.addWidget(self.back_btn)
        nav.addStretch(1)
        nav.addWidget(self.next_btn)
        root.addLayout(nav)

        self._set_kind("web")
        self._set_purpose("business")
        self._go(0)

    # ------------------------------------------------------------- step 1
    def _step_target(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(12)
        lay.addWidget(label("What do you want to check?", "H2"))
        row = QHBoxLayout()
        self.web_card = ChoiceCard("A website",
                                   "Your online shop, booking page or company website.")
        self.dev_card = ChoiceCard("A computer or device",
                                   "A server, office PC, NAS or router on your network, by "
                                   "its IP address.")
        self.web_card.clicked.connect(lambda: self._set_kind("web"))
        self.dev_card.clicked.connect(lambda: self._set_kind("device"))
        row.addWidget(self.web_card, 1)
        row.addWidget(self.dev_card, 1)
        lay.addLayout(row)

        self.target_label = label("", "H3")
        lay.addWidget(self.target_label)
        self.target = QLineEdit()
        self.target.setObjectName("Big")
        self.target.returnPressed.connect(self._next)
        lay.addWidget(self.target)
        self.target_hint = label("", "Hint", wrap=True)
        lay.addWidget(self.target_hint)

        lay.addSpacing(6)
        lay.addWidget(label("Who is this check for?", "H3"))
        prow = QHBoxLayout()
        self.purpose_group = QButtonGroup(self)
        for i, (key, text) in enumerate(PURPOSES.items()):
            rb = QRadioButton(text)
            rb.setProperty("value", key)
            self.purpose_group.addButton(rb, i)
            prow.addWidget(rb)
        prow.addStretch(1)
        self.purpose_group.buttonToggled.connect(
            lambda b, on: on and self._set_purpose(b.property("value")))
        lay.addLayout(prow)
        self.purpose_hint = label("", "Hint", wrap=True)
        lay.addWidget(self.purpose_hint)

        lay.addSpacing(6)
        lay.addWidget(label("Real check or practice?", "H3"))
        self.backend = QComboBox()
        self.backend.addItem("Real check of my system", "engine")
        for key in ("high", "medium", "low"):
            self.backend.addItem(f"Practice with sample data: {SCENARIOS[key]['label'].split(': ')[1]}"
                                 f" ({key} risk)", f"demo-{key}")
        self.backend.setCurrentIndex(max(0, self.backend.findData(self.cfg.get("backend",
                                                                               "engine"))))
        self.backend.currentIndexChanged.connect(self._backend_changed)
        lay.addWidget(self.backend)
        self.backend_hint = label("", "Hint", wrap=True)
        lay.addWidget(self.backend_hint)

        lay.addSpacing(6)
        self.authorised = QCheckBox("I own this system, or I have written permission to "
                                    "check it.")
        lay.addWidget(self.authorised)
        lay.addWidget(label("Checking systems without permission can be illegal (in Malaysia, "
                            "under the Computer Crimes Act 1997).", "Hint", wrap=True))
        lay.addStretch(1)
        return w

    def _set_kind(self, kind):
        self.kind = kind
        self.web_card.set_on(kind == "web")
        self.dev_card.set_on(kind == "device")
        if kind == "web":
            self.target_label.setText("Website address")
            self.target.setPlaceholderText("https://www.example.com")
            self.target_hint.setText("Copy it from your browser's address bar. For a test site "
                                     "on your own computer you can use e.g. localhost:3000.")
        else:
            self.target_label.setText("IP address of the computer or device")
            self.target.setPlaceholderText("192.168.1.10")
            self.target_hint.setText("Find it in your router's list of devices, or ask your IT "
                                     "person. A small range like 192.168.1.0/28 also works.")
        if hasattr(self, "profile_buttons"):
            self._refresh_profiles()

    def _set_purpose(self, purpose):
        self.purpose = purpose if purpose in PURPOSES else "business"
        for b in self.purpose_group.buttons():
            if b.property("value") == self.purpose and not b.isChecked():
                b.setChecked(True)
        learning = self.purpose == "learning"
        self.purpose_hint.setText(
            "Learning mode: no questions about a business. Problems are rated on their "
            "technical risk only, and the money page is skipped." if learning else
            "A few plain questions about your business help rate each problem. No private "
            "or financial details are needed.")
        if hasattr(self, "groups"):
            for key in BUSINESS_ONLY:
                self.question_cards[key].setVisible(not learning)
            self.function_box.setVisible(not learning)
            self.about_intro.setText(
                "Learning mode: only one question. Business questions are skipped." if learning
                else "Your answers decide how serious each problem is for YOUR business. "
                     "There are no wrong answers; pick the closest one.")
        if hasattr(self, "step_labels"):
            self.step_labels[MONEY_STEP].setVisible(not learning)
            self.step_seps[MONEY_STEP].setVisible(not learning)
            n = 0
            for i, lbl in enumerate(self.step_labels):
                if lbl.isVisibleTo(self) or not (learning and i == MONEY_STEP):
                    n += 1
                    lbl.setText(f"{n}. {STEPS[i]}")

    def _backend_changed(self):
        backend = self.backend.currentData()
        self.backend_changed.emit(backend)
        if backend.startswith("demo"):
            sc = SCENARIOS[backend.split("-")[1]]
            self.backend_hint.setText("Sample data is made up for practice and demos. Nothing "
                                      "on your network is touched. The answers on the next "
                                      "page are filled in for this example; you can change "
                                      "them.")
            self._set_kind("device")
            self._set_purpose(sc["context"].get("purpose", "business"))
            self.target.setText(sc["ip"])
            self._apply_answers(sc["context"])
        else:
            self.backend_hint.setText("")

    # ------------------------------------------------------------- step 2
    def _step_about(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)
        lay.addWidget(label("Tell us about this system", "H2"))
        self.about_intro = label("", "Muted", wrap=True)
        lay.addWidget(self.about_intro)
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        self.asset_name = QLineEdit()
        self.asset_name.setMaxLength(80)
        self.asset_name.setPlaceholderText("e.g. Online shop, Office file server")
        self.business_function = QLineEdit()
        self.business_function.setMaxLength(120)
        self.business_function.setPlaceholderText("e.g. Takes customer orders and payments")
        grid.addWidget(label("Give it a name", "H3"), 0, 0)
        grid.addWidget(self.asset_name, 1, 0)
        self.function_box = QWidget()
        fb = QVBoxLayout(self.function_box)
        fb.setContentsMargins(0, 0, 0, 0)
        fb.addWidget(label("What does it do for your business?", "H3"))
        fb.addWidget(self.business_function)
        grid.addWidget(self.function_box, 0, 1, 2, 1)
        lay.addLayout(grid)

        self.groups = {}
        self.question_cards = {}
        for key, q in QUESTIONS.items():
            card = Card(spacing=4, margins=14)
            card.body.addWidget(label(q["question"], "H3", wrap=True))
            card.body.addWidget(label(q["help"], "Hint", wrap=True))
            group = QButtonGroup(self)
            row = QHBoxLayout() if len(q["options"]) <= 3 else QVBoxLayout()
            for i, (value, text) in enumerate(q["options"].items()):
                rb = QRadioButton(text)
                rb.setProperty("value", value)
                group.addButton(rb, i)
                row.addWidget(rb)
                if value == q["default"]:
                    rb.setChecked(True)
            if isinstance(row, QHBoxLayout):
                row.addStretch(1)
            card.body.addLayout(row)
            self.groups[key] = group
            self.question_cards[key] = card
            lay.addWidget(card)
        lay.addStretch(1)
        return w

    def _apply_answers(self, ctx):
        self.show_money.setChecked(float(ctx.get("incident_cost") or 0) > 0)
        if ctx.get("incident_cost"):
            self.incident_cost.setValue(float(ctx["incident_cost"]))
        self.asset_name.setText(ctx.get("asset_name", ""))
        self.business_function.setText(ctx.get("business_function", ""))
        for key, group in self.groups.items():
            for button in group.buttons():
                if button.property("value") == ctx.get(key):
                    button.setChecked(True)

    # ------------------------------------------------------------- step 3
    def _step_money(self):
        b = self.cfg["business"]
        cur = b.get("currency", "RM")
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)
        lay.addWidget(label("Show figures in ringgit? (optional)", "H2"))
        lay.addWidget(label("You don't need to share any money details. Without them, the "
                            "report shows risk as percentages and ranks fixes by how much risk "
                            "each hour of work removes. If you want, add one rough figure and "
                            "VulnScan will also show the return on security investment (ROSI) "
                            f"in {cur}.", "Muted", wrap=True))
        self.show_money = QCheckBox(f"Also show the figures in {cur}")
        self.show_money.setChecked(float(b.get("incident_cost") or 0) > 0)
        lay.addWidget(self.show_money)
        self.money_box = QWidget()
        mb = QVBoxLayout(self.money_box)
        mb.setContentsMargins(0, 0, 0, 0)
        card = Card()
        card.body.addWidget(label("Roughly what would one serious incident on this system "
                                  "cost your business?", "H3", wrap=True))
        card.body.addWidget(label("Include lost sales, days staff can't work, paying someone "
                                  "to recover, and possible fines. This stays on your "
                                  "computer.", "Hint", wrap=True))
        self.incident_cost = QDoubleSpinBox()
        self.incident_cost.setRange(0, 1e9)
        self.incident_cost.setDecimals(0)
        self.incident_cost.setSingleStep(5000)
        self.incident_cost.setGroupSeparatorShown(True)
        self.incident_cost.setPrefix(f"{cur} ")
        self.incident_cost.setValue(float(b.get("incident_cost") or 0))
        self.incident_cost.setMaximumWidth(260)
        card.body.addWidget(self.incident_cost)
        card.body.addWidget(label("Please use your own estimate. For reference only: the Hiscox "
                                  "Cyber Readiness Report 2026 found firms under 250 staff "
                                  "report about USD 52,000 of cyber incident costs a year.",
                                  "Hint", wrap=True))
        mb.addWidget(card)
        card2 = Card()
        card2.body.addWidget(label("How much does an hour of IT help cost you?", "H3"))
        card2.body.addWidget(label("Default: RM 19.75, the median pay of technicians in "
                                   "Malaysia (DOSM Salaries & Wages Survey 2025: RM 3,852 a "
                                   "month for a 45-hour week).", "Hint", wrap=True))
        self.hourly_rate = QDoubleSpinBox()
        self.hourly_rate.setRange(0, 100000)
        self.hourly_rate.setDecimals(2)
        self.hourly_rate.setSingleStep(10)
        self.hourly_rate.setPrefix(f"{cur} ")
        self.hourly_rate.setValue(float(b.get("hourly_rate", 19.75)))
        self.hourly_rate.setMaximumWidth(200)
        card2.body.addWidget(self.hourly_rate)
        mb.addWidget(card2)
        lay.addWidget(self.money_box)
        self.money_box.setEnabled(self.show_money.isChecked())
        self.show_money.toggled.connect(self.money_box.setEnabled)
        lay.addStretch(1)
        return w

    # ------------------------------------------------------------- step 4
    def _step_profile(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(8)
        lay.addWidget(label("How thorough should the check be?", "H2"))
        self.profile_group = QButtonGroup(self)
        self.profile_buttons = {}
        for i, (key, p) in enumerate(self.cfg["profiles"].items()):
            card = Card(spacing=2, margins=12)
            rb = QRadioButton(p.get("label", key))
            rb.setStyleSheet("font-weight: 700;")
            rb.setProperty("key", key)
            self.profile_group.addButton(rb, i)
            card.body.addWidget(rb)
            text = p.get("description", "")
            if p.get("requires_admin") and not is_admin():
                text += " Run VulnScan as administrator (Windows) or with sudo (Linux) first."
            card.body.addWidget(label(text, "Hint", wrap=True))
            self.profile_buttons[key] = (rb, card)
            lay.addWidget(card)
        self.advanced = QCheckBox("Show advanced options")
        self.advanced.toggled.connect(self._refresh_profiles)
        lay.addWidget(self.advanced)
        self.web_note = label("Note: Quick, Standard and Thorough also scan the server behind "
                              "the website for open services. Only use them if you or your "
                              "provider own that server. 'Website check' is enough for sites "
                              "hosted by someone else.", "Banner", wrap=True)
        lay.addWidget(self.web_note)
        lay.addSpacing(6)
        lay.addWidget(label("Ready to start", "H3"))
        self.summary = label("", "Muted", wrap=True)
        lay.addWidget(self.summary)
        lay.addStretch(1)
        self._refresh_profiles()
        return w

    def _refresh_profiles(self):
        show_adv = self.advanced.isChecked()
        current = self.profile_group.checkedButton()
        shown = set()
        for key, (rb, card) in self.profile_buttons.items():
            p = self.cfg["profiles"][key]
            visible = (show_adv or not p.get("advanced")) and not (
                self.kind == "device" and p.get("web_only"))
            card.setVisible(visible)
            if visible:
                shown.add(key)
            elif rb.isChecked():
                rb.setAutoExclusive(False)
                rb.setChecked(False)
                rb.setAutoExclusive(True)
        if current is None or current.property("key") not in shown or not current.isChecked():
            default = "web" if self.kind == "web" and "web" in self.profile_buttons else \
                self.cfg.get("default_profile", "service")
            if default in self.profile_buttons:
                self.profile_buttons[default][0].setChecked(True)
        self.web_note.setVisible(self.kind == "web")

    # ------------------------------------------------------------- flow
    def _go(self, index):
        index = max(0, min(index, self.stack.count() - 1))
        self.stack.setCurrentIndex(index)
        for i, lbl in enumerate(self.step_labels):
            lbl.setObjectName("StepOn" if i == index else "Step")
            lbl.style().unpolish(lbl)
            lbl.style().polish(lbl)
        self.back_btn.setVisible(index > 0)
        last = index == self.stack.count() - 1
        self.next_btn.setText("Start check" if last else "Next ›")
        self.next_btn.setEnabled(not (last and self.busy))
        if last:
            self._refresh_profiles()
            self._update_summary()
        self.error.hide()

    def _back(self):
        prev = self.stack.currentIndex() - 1
        if prev == MONEY_STEP and self.purpose == "learning":
            prev -= 1
        self._go(prev)

    def _normalised_target(self):
        info = parse_target(self.target.text(), self.cfg["limits"]["max_addresses"])
        if self.kind == "web" and info["kind"] in ("host", "ip"):
            info = parse_target(f"https://{info['host']}/")
        if self.kind == "web" and info["kind"] == "cidr":
            raise ValueError("A website check needs one web address, not a range.")
        return info

    def _next(self):
        index = self.stack.currentIndex()
        if index == 0:
            errors = []
            try:
                self._normalised_target()
            except ValueError as exc:
                errors.append(str(exc))
            if not self.authorised.isChecked():
                errors.append("Please confirm you own this system or have permission to "
                              "check it.")
            if errors:
                self.error.setText("\n".join(errors))
                self.error.show()
                return
        if index < self.stack.count() - 1:
            nxt = index + 1
            if nxt == MONEY_STEP and self.purpose == "learning":
                nxt += 1
            self._go(nxt)
            return
        self._start()

    def context(self):
        money = self.purpose == "business" and self.show_money.isChecked()
        raw = {"purpose": self.purpose,
               "asset_name": self.asset_name.text(),
               "business_function": self.business_function.text(),
               "incident_cost": self.incident_cost.value() if money else 0,
               "hourly_rate": self.hourly_rate.value(),
               "currency": self.cfg["business"].get("currency", "RM")}
        for key, group in self.groups.items():
            button = group.checkedButton()
            raw[key] = button.property("value") if button else QUESTIONS[key]["default"]
        return clean_context(raw, self.cfg["business"])

    def _profile(self):
        button = self.profile_group.checkedButton()
        return button.property("key") if button else self.cfg.get("default_profile")

    def _update_summary(self):
        try:
            target = self._normalised_target()["target"]
        except ValueError:
            target = self.target.text()
        ctx = self.context()
        p = self.cfg["profiles"].get(self._profile(), {})
        source = self.backend.currentText()
        if ctx["purpose"] == "learning":
            about = (f"Learning mode (technical risk only)  ·  Reachable from the internet: "
                     f"{answer_label(ctx, 'exposure')}")
        else:
            money = (f"{ctx['currency']} figures shown" if ctx.get("incident_cost")
                     else "percentages only")
            about = (f"Reachable from the internet: {answer_label(ctx, 'exposure')}  ·  "
                     f"Personal data: {answer_label(ctx, 'personal_records')}  ·  {money}")
        self.summary.setText(
            f"Checking: {target}\nName: {ctx['asset_name'] or '-'}\n{about}\n"
            f"Check type: {p.get('label', '')}  ·  {source}")

    def _start(self):
        if self.busy:
            return
        try:
            target = self._normalised_target()["target"]
        except ValueError as exc:
            self.error.setText(str(exc))
            self.error.show()
            self._go(0)
            return
        profile = self._profile()
        if self.cfg["profiles"].get(profile, {}).get("web_only"):
            if not target.startswith(("http://", "https://")):
                self.error.setText("The website check needs a web address.")
                self.error.show()
                return
        self.start_requested.emit(target, profile, self.context(), self.backend.currentData())

    def set_busy(self, busy: bool):
        self.busy = busy
        if self.stack.currentIndex() == self.stack.count() - 1:
            self.next_btn.setEnabled(not busy)
        self.next_btn.setText("Check in progress..." if busy and
                              self.stack.currentIndex() == self.stack.count() - 1 else
                              ("Start check" if self.stack.currentIndex() ==
                               self.stack.count() - 1 else "Next ›"))

    def reset(self):
        self._go(0)
