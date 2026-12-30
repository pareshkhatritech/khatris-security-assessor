"""Qt desktop UI for Khatri's Security Assessor.

Requires PySide6 (QtWebEngine included in current PySide6 Addons wheels).
The existing scanner modules are intentionally reused.
"""
from __future__ import annotations

import html
import json
import os
import queue
import shutil
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QObject, QTimer, QUrl, Signal, Qt
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFileDialog, QGridLayout, QHBoxLayout,
    QLabel, QLineEdit, QMainWindow, QMessageBox, QPlainTextEdit, QPushButton,
    QSplitter, QTabWidget, QTableWidget, QTableWidgetItem, QTextEdit,
    QVBoxLayout, QWidget, QHeaderView,
)
from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile, QWebEngineScript
from PySide6.QtWebEngineWidgets import QWebEngineView

from target_validator import validate_target, TargetValidationError
from network_scanner import scan_tcp_services, ScanError, resolve_public_target
from web_assessor import assess_website, prepare_url, run_tool, WebAssessmentError

APP_NAME = "Khatri's Security Assessor"
STATUS_VALUES = ("NOT RUN", "RUNNING", "PASS", "FAIL", "SKIPPED", "BLOCKED", "ERROR", "TIMEOUT", "PARTIAL")

TASKS = [
    (1, "Target & authorization", "Validate target and enforce authorization before scans."),
    (2, "Browser functional smoke test", "Inspect the currently loaded page and record browser actions."),
    (3, "Website discovery", "Identify website technology and optional HTTP/WAF metadata."),
    (4, "Network services", "Scan the configured top 20 TCP ports with Nmap."),
    (5, "TLS / HTTPS", "Review TLS protocols, certificate and cipher configuration."),
    (6, "DNS & domain configuration", "Run standard DNS checks and check SPF/DMARC when dig is available."),
    (7, "Web application security", "Run the selected ZAP/Nikto/Nuclei and related web checks."),
    (8, "Authentication & authorization", "Manual checklist for roles, sessions, login and access control."),
    (9, "Source & dependency security", "Run Trivy and Gitleaks against a local source directory."),
    (10, "Performance baseline", "Measure a single authorized HTTP response; not a load test."),
    (11, "Browser compatibility", "Optional Playwright smoke test in Chromium, Firefox and WebKit."),
    (12, "Accessibility audit", "Inspect page title, language, labels, image alt text and browser errors."),
    (13, "Database & data integrity", "Manual checks for migrations, validation, permissions, backup and restore."),
    (14, "Deployment readiness", "Check security headers and provide production/recovery checklist."),
]

BROWSER_INSTALL_SCRIPT = r"""
(() => {
  if (window.__khatriRecorderInstalled) return;
  window.__khatriRecorderInstalled = true;
  window.__khatriEvents = window.__khatriEvents || [];
  const add = (type, detail={}) => {
    try { window.__khatriEvents.push({time:new Date().toISOString(), type, detail}); } catch(e) {}
  };
  document.addEventListener('click', e => {
    const el = e.target && e.target.closest ? e.target.closest('a,button,input,[role="button"]') : e.target;
    if (!el) return;
    add('click', {tag:el.tagName, text:(el.innerText || el.value || '').trim().slice(0,120),
      href:el.href || '', type:el.type || ''});
  }, true);
  document.addEventListener('submit', e => {
    const f=e.target;
    add('form-submit', {method:(f.method||'get').toUpperCase(), action:f.action||location.href,
      fields:Array.from(f.elements||[]).map(x=>({name:x.name||'',type:x.type||''})).slice(0,50)});
  }, true);
  window.addEventListener('error', e => add('javascript-error', {message:e.message||'resource error', source:e.filename||'', line:e.lineno||0}));
  window.addEventListener('unhandledrejection', e => add('unhandled-rejection', {message:String(e.reason||'unknown').slice(0,200)}));
  add('page-ready', {url:location.href, title:document.title});
})();
"""

FUNCTIONAL_AUDIT_JS = r"""
(() => {
 const imgs=Array.from(document.images);
 const links=Array.from(document.querySelectorAll('a[href]'));
 const forms=Array.from(document.forms);
 const events=window.__khatriEvents || [];
 const broken=imgs.filter(i=>i.complete && i.naturalWidth===0 && !!i.src).map(i=>i.src).slice(0,50);
 return {url:location.href,title:document.title,readyState:document.readyState,
   imageCount:imgs.length,brokenImages:broken,linkCount:links.length,
   formCount:forms.length,formSummary:forms.map(f=>({method:(f.method||'get').toUpperCase(),action:f.action||location.href,fields:f.elements.length})).slice(0,50),
   recordedEvents:events.slice(-200), jsErrors:events.filter(e=>e.type==='javascript-error'||e.type==='unhandled-rejection').slice(-50)};
})()
"""

ACCESSIBILITY_AUDIT_JS = r"""
(() => {
 const els=Array.from(document.querySelectorAll('input,select,textarea,button,[role="button"]'));
 const unlabeled=els.filter(e=>{
   if (e.type==='hidden' || e.getAttribute('aria-hidden')==='true') return false;
   const label=e.labels && e.labels.length;
   const named=(e.getAttribute('aria-label')||e.getAttribute('aria-labelledby')||e.title||'').trim();
   const wrapped=!!e.closest('label');
   return !label && !named && !wrapped && !(e.innerText||'').trim();
 }).map(e=>({tag:e.tagName,type:e.type||'',name:e.name||'',id:e.id||''})).slice(0,100);
 const missingAlt=Array.from(document.images).filter(i=>!i.hasAttribute('alt')).map(i=>i.src).slice(0,100);
 const noTitle=!document.title.trim();
 const noLang=!document.documentElement.getAttribute('lang');
 const contrastNote='Automated DOM-only audit; color contrast, keyboard use, screen-reader behavior and cross-browser rendering need manual or dedicated tests.';
 return {url:location.href,title:document.title,noTitle,noDocumentLanguage:noLang,unlabeledControls:unlabeled,
   imagesMissingAlt:missingAlt,documentLanguage:document.documentElement.getAttribute('lang')||'',contrastNote,
   recordedErrors:(window.__khatriEvents||[]).filter(e=>e.type==='javascript-error'||e.type==='unhandled-rejection').slice(-50)};
})()
"""


class TaskBlockedError(PermissionError):
    """A task prerequisite is missing; the task should not run."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not silently follow redirects outside the explicitly entered scope."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class WorkerSignals(QObject):
    log = Signal(str)
    result = Signal(int, object)


class InstrumentedPage(QWebEnginePage):
    console_message = Signal(str)
    navigation_event = Signal(str)

    def acceptNavigationRequest(self, url, navigation_type, is_main_frame):
        if is_main_frame:
            self.navigation_event.emit(f"Browser navigation requested: {url.toString()}")
        return super().acceptNavigationRequest(url, navigation_type, is_main_frame)

    def javaScriptConsoleMessage(self, level, message, line_number, source_id):
        self.console_message.emit(f"Browser console [{level}] {message} ({source_id}:{line_number})")


class SecurityAssessor(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.resize(1360, 900)
        self.setMinimumSize(1000, 680)
        self.authorized = False
        self.running = False
        self.full_plan_queue: list[int] = []
        self.results_by_task = {task[0]: {"task_id": task[0], "task": task[1], "status": "NOT RUN", "started_at": None, "finished_at": None, "duration_seconds": None, "summary": "Not run", "details": "", "evidence": []} for task in TASKS}
        self.browser_events_seen = 0
        self.last_browser_audit = None
        self.signals = WorkerSignals()
        self.signals.log.connect(self.append_log)
        self.signals.result.connect(self.finish_task)
        self._build_ui()
        self._install_recorder()
        self.browser_poll = QTimer(self)
        self.browser_poll.timeout.connect(self.collect_browser_events)
        self.browser_poll.start(1200)
        self._refresh_task_table()
        self.append_log("Application ready. Tasks can be started independently; Run Full Plan executes them sequentially.")

    def _build_ui(self):
        central = QWidget()
        outer = QVBoxLayout(central)
        self.setCentralWidget(central)
        title_row = QHBoxLayout()
        title = QLabel(APP_NAME)
        title.setStyleSheet("font-size:22px;font-weight:700")
        title_row.addWidget(title)
        title_row.addStretch(1)
        self.status_label = QLabel("Ready")
        title_row.addWidget(self.status_label)
        outer.addLayout(title_row)

        target_row = QGridLayout()
        target_row.addWidget(QLabel("Target URL / hostname / IPv4"), 0, 0)
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("https://your-authorized-site.example/")
        target_row.addWidget(self.target_input, 0, 1, 1, 5)
        self.auth_check = QCheckBox("I own this target or have explicit permission to assess it")
        target_row.addWidget(self.auth_check, 1, 0, 1, 3)
        target_row.addWidget(QLabel("Local source directory (optional)"), 2, 0)
        self.source_input = QLineEdit()
        self.source_input.setPlaceholderText("/path/to/your/source-code")
        target_row.addWidget(self.source_input, 2, 1, 1, 4)
        browse_source = QPushButton("Browse…")
        browse_source.clicked.connect(self.choose_source_dir)
        target_row.addWidget(browse_source, 2, 5)
        outer.addLayout(target_row)

        tools_row = QHBoxLayout()
        self.opt_httpx = QCheckBox("HTTPX")
        self.opt_waf = QCheckBox("WAFW00F")
        self.opt_sslscan = QCheckBox("SSLScan")
        self.opt_zap = QCheckBox("ZAP passive")
        self.opt_nikto = QCheckBox("Nikto")
        self.opt_nuclei = QCheckBox("Nuclei")
        for item in (self.opt_httpx, self.opt_waf, self.opt_sslscan, self.opt_zap, self.opt_nikto, self.opt_nuclei):
            tools_row.addWidget(item)
        tools_row.addStretch(1)
        outer.addLayout(tools_row)

        self.main_tabs = QTabWidget()
        outer.addWidget(self.main_tabs, 1)

        plan_tab = QWidget()
        plan_layout = QVBoxLayout(plan_tab)
        action_row = QHBoxLayout()
        self.run_all_btn = QPushButton("Run Full Plan (01–14)")
        self.run_all_btn.clicked.connect(self.start_full_plan)
        self.run_selected_btn = QPushButton("Run Selected Task")
        self.run_selected_btn.clicked.connect(self.run_selected_task)
        self.validate_btn = QPushButton("Run Task 01")
        self.validate_btn.clicked.connect(lambda: self.start_task(1))
        self.export_json_btn = QPushButton("Export JSON")
        self.export_json_btn.clicked.connect(self.export_json)
        self.export_html_btn = QPushButton("Export HTML")
        self.export_html_btn.clicked.connect(self.export_html)
        for b in (self.run_all_btn, self.run_selected_btn, self.validate_btn, self.export_json_btn, self.export_html_btn):
            action_row.addWidget(b)
        plan_layout.addLayout(action_row)
        self.task_table = QTableWidget(len(TASKS), 4)
        self.task_table.setHorizontalHeaderLabels(["#", "Task", "Status", "Description"])
        self.task_table.verticalHeader().setVisible(False)
        self.task_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.task_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.task_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.task_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.task_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.task_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        plan_layout.addWidget(self.task_table, 2)

        manual_row = QHBoxLayout()
        manual_row.addWidget(QLabel("Manual result for selected task:"))
        self.manual_status = QComboBox()
        self.manual_status.addItems(["PASS", "FAIL", "SKIPPED", "BLOCKED"])
        manual_row.addWidget(self.manual_status)
        self.manual_evidence = QLineEdit()
        self.manual_evidence.setPlaceholderText("Evidence / notes for manual task result")
        manual_row.addWidget(self.manual_evidence, 1)
        self.manual_apply_btn = QPushButton("Save Manual Result")
        self.manual_apply_btn.clicked.connect(self.apply_manual_result)
        manual_row.addWidget(self.manual_apply_btn)
        plan_layout.addLayout(manual_row)
        self.main_tabs.addTab(plan_tab, "Numbered Test Plan")

        browser_tab = QWidget()
        browser_layout = QVBoxLayout(browser_tab)
        nav = QHBoxLayout()
        self.back_btn = QPushButton("←")
        self.back_btn.clicked.connect(self.browser_back)
        self.forward_btn = QPushButton("→")
        self.forward_btn.clicked.connect(self.browser_forward)
        self.reload_btn = QPushButton("Reload")
        self.reload_btn.clicked.connect(self.browser_reload)
        self.browser_url = QLineEdit()
        self.browser_url.setPlaceholderText("https://your-site.example/")
        self.browser_url.returnPressed.connect(self.browser_go)
        self.go_btn = QPushButton("Go")
        self.go_btn.clicked.connect(self.browser_go)
        self.use_target_btn = QPushButton("Open Target")
        self.use_target_btn.clicked.connect(self.browser_open_target)
        for w in (self.back_btn, self.forward_btn, self.reload_btn, self.browser_url, self.go_btn, self.use_target_btn):
            nav.addWidget(w)
        browser_layout.addLayout(nav)
        self.browser = QWebEngineView()
        # An off-the-record profile keeps browser cookies/cache in this session only.
        self.browser_profile = QWebEngineProfile(self)
        self.browser_page = InstrumentedPage(self.browser_profile, self.browser)
        self.browser.setPage(self.browser_page)
        self.browser_page.urlChanged.connect(self.browser_url_changed)
        self.browser_page.loadStarted.connect(lambda: self.append_log("Browser navigation started."))
        self.browser_page.loadFinished.connect(self.browser_load_finished)
        self.browser_page.console_message.connect(self.append_log)
        self.browser_page.navigation_event.connect(self.append_log)
        browser_layout.addWidget(self.browser, 1)
        self.browser_note = QLabel("Browser interactions are recorded locally: clicks, form submissions and JavaScript errors. Password and field values are not recorded.")
        self.browser_note.setWordWrap(True)
        browser_layout.addWidget(self.browser_note)
        self.main_tabs.addTab(browser_tab, "Internal Browser & Recorder")

        results_tab = QWidget()
        results_layout = QVBoxLayout(results_tab)
        self.result_text = QPlainTextEdit()
        self.result_text.setReadOnly(True)
        results_layout.addWidget(self.result_text)
        self.main_tabs.addTab(results_tab, "Results & Evidence")

        log_tab = QWidget()
        log_layout = QVBoxLayout(log_tab)
        self.log_text = QPlainTextEdit()
        self.log_text.setReadOnly(True)
        log_layout.addWidget(self.log_text)
        self.main_tabs.addTab(log_tab, "Execution Log")

        menu = self.menuBar().addMenu("File")
        open_target = QAction("Open target in browser", self)
        open_target.triggered.connect(self.browser_open_target)
        menu.addAction(open_target)
        menu.addSeparator()
        quit_action = QAction("Quit", self)
        quit_action.triggered.connect(self.close)
        menu.addAction(quit_action)

    def _install_recorder(self):
        script = QWebEngineScript()
        script.setName("KhatriInteractionRecorder")
        script.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentReady)
        script.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
        script.setRunsOnSubFrames(False)
        script.setSourceCode(BROWSER_INSTALL_SCRIPT)
        self.browser_page.scripts().insert(script)

    def choose_source_dir(self):
        directory = QFileDialog.getExistingDirectory(self, "Choose local source directory")
        if directory:
            self.source_input.setText(directory)

    def append_log(self, message):
        stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        self.log_text.appendPlainText(f"[{stamp}] {message}")

    def append_result(self, text):
        self.result_text.appendPlainText(f"\n{'=' * 76}\n{text}\n")

    def _refresh_task_table(self):
        for row, (task_id, name, description) in enumerate(TASKS):
            for col, value in enumerate((f"{task_id:02d}", name, self.results_by_task[task_id]["status"], description)):
                item = QTableWidgetItem(str(value))
                if col == 2:
                    status = self.results_by_task[task_id]["status"]
                    if status == "PASS": item.setForeground(Qt.GlobalColor.darkGreen)
                    elif status in ("FAIL", "ERROR", "TIMEOUT"): item.setForeground(Qt.GlobalColor.red)
                    elif status in ("BLOCKED", "PARTIAL"): item.setForeground(Qt.GlobalColor.darkYellow)
                self.task_table.setItem(row, col, item)
        self.task_table.selectRow(0 if self.task_table.currentRow() < 0 else self.task_table.currentRow())

    def _set_task_result(self, task_id, status, summary, details="", evidence=None, started_at=None, duration=None):
        old = self.results_by_task[task_id]
        old.update({"status": status, "summary": summary, "details": details,
                    "evidence": evidence or [], "finished_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                    "duration_seconds": duration})
        if started_at:
            old["started_at"] = started_at
        self._refresh_task_table()
        self.append_result(f"TASK {task_id:02d} — {old['task']}\nStatus: {status}\nSummary: {summary}\n{details}")

    def _validate_authorized_target(self):
        if not self.auth_check.isChecked():
            raise PermissionError("Authorization checkbox is required before assessment tasks can run.")
        raw = self.target_input.text().strip()
        if not raw:
            raise ValueError("Enter a target first.")
        return validate_target(raw)

    def _selected_task_id(self):
        row = self.task_table.currentRow()
        if row < 0:
            return None
        return row + 1

    def run_selected_task(self):
        task_id = self._selected_task_id()
        if task_id is None:
            QMessageBox.information(self, "Select a task", "Select a numbered task first.")
            return
        self.start_task(task_id)

    def start_task(self, task_id):
        if self.running:
            QMessageBox.information(self, "Task already running", "To keep the app stable, tasks run one at a time. Wait for the current task to finish.")
            return
        try:
            target_info = self._validate_authorized_target()
            # DNS is part of preflight for hostnames: reject domains that resolve
            # to private/reserved destinations before any assessment request.
            resolve_public_target(target_info["hostname"])
        except Exception as exc:
            self._set_task_result(task_id, "BLOCKED", "Preflight requirement not met", str(exc))
            if self.full_plan_queue:
                QTimer.singleShot(0, self._continue_full_plan)
            return
        if task_id in (8, 13):
            self._set_task_result(task_id, "BLOCKED", "Manual application/data tests required", self._manual_checklist(task_id))
            self.main_tabs.setCurrentIndex(0)
            return
        if task_id in (2, 12):
            if not self.browser.url().isValid() or not self.browser.url().scheme():
                self._set_task_result(task_id, "BLOCKED", "Open a page in the internal browser first", "Use the Internal Browser tab and load your authorized website, then run this task again.")
                return
            try:
                target_host = validate_target(self.target_input.text().strip())["hostname"]
                browser_host = (self.browser.url().host() or "").lower().rstrip(".")
                if browser_host != target_host:
                    raise ValueError(f"Browser host {browser_host!r} does not match assessment target {target_host!r}. Use Open Target first.")
            except Exception as exc:
                self._set_task_result(task_id, "BLOCKED", "Browser scope check failed", str(exc))
                if self.full_plan_queue:
                    QTimer.singleShot(0, self._continue_full_plan)
                return
            self._run_browser_audit(task_id)
            return
        self._run_threaded_task(task_id)

    def _run_browser_audit(self, task_id):
        if self.running:
            return
        self.running = True
        started = datetime.now().astimezone().isoformat(timespec="seconds")
        self.results_by_task[task_id].update({"status": "RUNNING", "started_at": started})
        self._refresh_task_table()
        js = FUNCTIONAL_AUDIT_JS if task_id == 2 else ACCESSIBILITY_AUDIT_JS
        self.browser_page.runJavaScript(js, lambda data: self._browser_audit_done(task_id, data, started))

    def _browser_audit_done(self, task_id, data, started):
        self.running = False
        if not isinstance(data, dict):
            status, summary, details = "ERROR", "Browser audit did not return data", "Page JavaScript execution may have been blocked. Reload the page and retry."
        else:
            self.last_browser_audit = data
            issues = []
            if task_id == 2:
                if data.get("readyState") != "complete": issues.append("Document did not report readyState=complete")
                if data.get("brokenImages"): issues.append(f"Broken images: {len(data['brokenImages'])}")
                if data.get("jsErrors"): issues.append(f"Recorded JavaScript errors: {len(data['jsErrors'])}")
                status = "FAIL" if issues else "PASS"
                summary = "Browser functional smoke test completed" if not issues else "Browser smoke test found issues"
            else:
                if data.get("noTitle"): issues.append("Missing document title")
                if data.get("noDocumentLanguage"): issues.append("Missing document language attribute")
                if data.get("unlabeledControls"): issues.append(f"Controls without detectable accessible names: {len(data['unlabeledControls'])}")
                if data.get("imagesMissingAlt"): issues.append(f"Images missing alt attribute: {len(data['imagesMissingAlt'])}")
                if data.get("recordedErrors"): issues.append(f"Recorded JavaScript errors: {len(data['recordedErrors'])}")
                status = "FAIL" if issues else "PASS"
                summary = "Browser DOM/accessibility smoke audit completed" if not issues else "Browser DOM audit found issues"
            details = json.dumps(data, indent=2, ensure_ascii=False)
            if issues:
                details = "Issues: " + "; ".join(issues) + "\n\n" + details
            if task_id == 12:
                details += "\n\nLimitations: this is a DOM-only audit in the current embedded browser. It does not prove WCAG conformance, color contrast, keyboard accessibility, or cross-browser compatibility."
        elapsed = None
        try: elapsed = (datetime.now().astimezone() - datetime.fromisoformat(started)).total_seconds()
        except Exception: pass
        self._set_task_result(task_id, status, summary, details, evidence=[data] if isinstance(data, dict) else [], started_at=started, duration=elapsed)
        self.append_log(f"Task {task_id:02d} completed with status {status}.")
        self._continue_full_plan()

    def _run_threaded_task(self, task_id):
        self.running = True
        started = datetime.now().astimezone().isoformat(timespec="seconds")
        self.results_by_task[task_id].update({"status": "RUNNING", "started_at": started, "summary": "Running"})
        self._refresh_task_table()
        self.status_label.setText(f"Task {task_id:02d} running…")
        target_text = self.target_input.text().strip()
        source_path = self.source_input.text().strip()
        options = {"httpx": self.opt_httpx.isChecked(), "waf": self.opt_waf.isChecked(),
                   "sslscan": self.opt_sslscan.isChecked(), "zap": self.opt_zap.isChecked(),
                   "nikto": self.opt_nikto.isChecked(), "nuclei": self.opt_nuclei.isChecked()}
        authorization_confirmed = self.auth_check.isChecked()
        def worker():
            start_mono = time.monotonic()
            start_iso = datetime.now().astimezone().isoformat(timespec="seconds")
            try:
                result = self._execute_task(task_id, target_text, source_path, options, authorization_confirmed)
                result.setdefault("started_at", start_iso)
                result.setdefault("duration_seconds", round(time.monotonic() - start_mono, 2))
            except PermissionError as exc:
                result = {"status": "BLOCKED", "summary": "Authorization or scope preflight blocked the task", "details": str(exc)}
            except (TargetValidationError, ValueError, WebAssessmentError, ScanError) as exc:
                result = {"status": "ERROR", "summary": "Task could not complete", "details": str(exc)}
            except Exception as exc:
                result = {"status": "ERROR", "summary": f"Unexpected {type(exc).__name__}", "details": str(exc)}
            self.signals.result.emit(task_id, result)
        threading.Thread(target=worker, name=f"assessor-task-{task_id}", daemon=True).start()

    def _execute_task(self, task_id, raw_target, source_path, options, authorization_confirmed):
        self.signals.log.emit(f"Task {task_id:02d} started.")
        target = validate_target(raw_target)
        if not authorization_confirmed:
            raise PermissionError("Authorization checkbox is required.")
        if task_id == 1:
            resolved = resolve_public_target(target["hostname"])
            details = dict(target)
            details["validated_public_ipv4"] = resolved
            return {"status": "PASS", "summary": "Target syntax, authorization and public IPv4 scope checks passed", "details": json.dumps(details, indent=2)}
        if task_id == 3:
            if target["mode"] != "web": raise TaskBlockedError("Enter a full HTTP(S) URL for website discovery.")
            prepared = prepare_url(raw_target)
            results = [run_tool("WhatWeb", ["whatweb", "--color=never", prepared["url"]], timeout=90, log_callback=self.signals.log.emit)]
            if options["httpx"]:
                results.append(run_tool("ProjectDiscovery HTTPX", ["httpx-toolkit", "-u", prepared["url"], "-sc", "-title", "-server", "-td", "-timeout", "8", "-rl", "2", "-silent"], timeout=45, log_callback=self.signals.log.emit))
            if options["waf"]:
                results.append(run_tool("WAFW00F", ["wafw00f", "-r", prepared["url"]], timeout=60, log_callback=self.signals.log.emit))
            return self._aggregate_tools(results, "Website discovery completed")
        if task_id == 4:
            if target["mode"] == "web": host = target["hostname"]
            else: host = target["hostname"]
            result = scan_tcp_services(host, log_callback=self.signals.log.emit)
            return {"status": "PASS", "summary": f"Nmap completed; {len(result.get('open_ports', []))} open TCP port(s) reported", "details": json.dumps(result, indent=2)}
        if task_id == 5:
            if target["mode"] != "web" or target["scheme"] != "https": raise TaskBlockedError("TLS task requires an HTTPS URL.")
            prepared = prepare_url(raw_target)
            host = prepared["hostname"] + (f":{prepared['port']}" if prepared["port"] != 443 else "")
            results = [run_tool("testssl.sh", ["testssl", "--fast", "--warnings", "batch", host], timeout=180, log_callback=self.signals.log.emit)]
            if options["sslscan"]:
                results.append(run_tool("SSLScan", ["sslscan", "--ipv4", "--no-colour", f"--sni-name={prepared['hostname']}", host], timeout=90, log_callback=self.signals.log.emit))
            return self._aggregate_tools(results, "TLS assessment finished; review partial/time-out output")
        if task_id == 6:
            host = target["hostname"]
            results = [run_tool("DNSRecon standard checks", ["dnsrecon", "-d", host, "-t", "std", "--threads", "2", "--lifetime", "2"], timeout=60, log_callback=self.signals.log.emit)]
            dig = shutil.which("dig")
            if dig:
                for record_name in (host, f"_dmarc.{host}"):
                    results.append(run_tool(f"DNS TXT: {record_name}", [dig, "+time=3", "+tries=1", "+short", "TXT", record_name], timeout=8, log_callback=self.signals.log.emit))
            else:
                results.append({"tool": "SPF/DMARC TXT follow-up", "status": "unavailable", "output": "dig is not installed; SPF/DMARC TXT checks were not run."})
            return self._aggregate_tools(results, "DNS checks completed")
        if task_id == 7:
            if target["mode"] != "web": raise TaskBlockedError("Web application security checks require a full HTTP(S) URL.")
            if not any(options[k] for k in ("zap", "nikto", "nuclei", "waf", "httpx", "sslscan")):
                raise TaskBlockedError("Select at least one optional check (ZAP, Nikto, Nuclei, WAFW00F, HTTPX or SSLScan) before running Task 07.")
            result = assess_website(raw_target, include_nikto=options["nikto"], include_nuclei=options["nuclei"], log_callback=self.signals.log.emit, include_wafw00f=options["waf"], include_httpx=options["httpx"], include_sslscan=options["sslscan"], include_zap=options["zap"])
            statuses = [r.get("status", "error") for r in result.get("results", [])]
            status = "PASS" if statuses and all(s == "completed" for s in statuses) else ("PARTIAL" if any(s in ("completed", "partial") for s in statuses) else "ERROR")
            return {"status": status, "summary": f"Web security workflow returned {len(statuses)} tool result(s)", "details": json.dumps(result, indent=2, ensure_ascii=False), "evidence": result.get("results", [])}
        if task_id == 9:
            if not source_path or not Path(source_path).is_dir(): raise TaskBlockedError("Choose an existing local source directory first.")
            tools = []
            trivy = shutil.which("trivy")
            gitleaks = shutil.which("gitleaks")
            if trivy: tools.append(run_tool("Trivy filesystem scan", [trivy, "fs", "--scanners", "vuln,misconfig,secret", source_path], timeout=180, log_callback=self.signals.log.emit))
            else: tools.append({"tool": "Trivy", "status": "unavailable", "output": "Trivy is not installed."})
            if gitleaks: tools.append(run_tool("Gitleaks directory scan", [gitleaks, "dir", "--no-banner", source_path], timeout=120, log_callback=self.signals.log.emit))
            else: tools.append({"tool": "Gitleaks", "status": "unavailable", "output": "Gitleaks is not installed."})
            return self._aggregate_tools(tools, "Source/dependency checks finished")
        if task_id == 10:
            if target["mode"] != "web": raise TaskBlockedError("Performance baseline requires a full HTTP(S) URL.")
            prepared = prepare_url(raw_target)
            start = time.monotonic()
            request = urllib.request.Request(prepared["url"], headers={"User-Agent": "KhatrisSecurityAssessor/1.0"}, method="GET")
            try:
                with urllib.request.build_opener(_NoRedirect()).open(request, timeout=15) as response:
                    body = response.read(1024)
                    elapsed = round((time.monotonic() - start) * 1000, 2)
                    details = {"url": prepared["url"], "status_code": response.status, "elapsed_ms": elapsed, "sample_bytes_read": len(body), "note": "Single-request baseline only; this is not a load test."}
                    status = "PASS" if response.status < 500 else "FAIL"
                    return {"status": status, "summary": f"Single-request response in {elapsed} ms (HTTP {response.status})", "details": json.dumps(details, indent=2)}
            except urllib.error.HTTPError as exc:
                elapsed = round((time.monotonic() - start) * 1000, 2)
                return {"status": "FAIL", "summary": f"HTTP error {exc.code}", "details": f"Elapsed: {elapsed} ms\n{exc}"}
        if task_id == 11:
            if target["mode"] != "web": raise TaskBlockedError("Browser compatibility checks require a full HTTP(S) URL.")
            prepared = prepare_url(raw_target)
            try:
                from playwright.sync_api import sync_playwright
            except ImportError as exc:
                raise TaskBlockedError("Playwright is not installed. Install requirements-browser.txt, then install browser engines with `python -m playwright install chromium firefox webkit`.") from exc
            engine_results = []
            with sync_playwright() as playwright:
                for engine_name in ("chromium", "firefox", "webkit"):
                    launcher = getattr(playwright, engine_name)
                    browser = None
                    try:
                        browser = launcher.launch(headless=True)
                        page = browser.new_page()
                        page_errors = []
                        page.on("pageerror", lambda error, bucket=page_errors: bucket.append(str(error)))
                        response = page.goto(prepared["url"], wait_until="domcontentloaded", timeout=15000)
                        engine_results.append({"engine": engine_name, "status_code": response.status if response else None, "title": page.title(), "url": page.url, "page_errors": page_errors, "status": "completed"})
                    except Exception as exc:
                        engine_results.append({"engine": engine_name, "status": "unavailable_or_error", "error": f"{type(exc).__name__}: {exc}"})
                    finally:
                        if browser is not None:
                            browser.close()
            available = [r for r in engine_results if r.get("status") == "completed"]
            if not available:
                return {"status": "BLOCKED", "summary": "No Playwright browser engine could run", "details": json.dumps(engine_results, indent=2)}
            missing = [r["engine"] for r in engine_results if r.get("status") != "completed"]
            bad = [r for r in available if (r.get("status_code") and r["status_code"] >= 500) or r.get("page_errors")]
            status = "FAIL" if bad else ("PARTIAL" if missing else "PASS")
            return {"status": status, "summary": f"Browser compatibility smoke test: {len(available)}/3 engines completed", "details": json.dumps(engine_results, indent=2, ensure_ascii=False), "evidence": engine_results}
        if task_id == 14:
            if target["mode"] != "web": raise TaskBlockedError("Deployment header checks require a full HTTP(S) URL.")
            prepared = prepare_url(raw_target)
            req = urllib.request.Request(prepared["url"], headers={"User-Agent": "KhatrisSecurityAssessor/1.0"}, method="GET")
            start = time.monotonic()
            try:
                with urllib.request.build_opener(_NoRedirect()).open(req, timeout=15) as response:
                    headers = {k.lower(): v for k, v in response.headers.items()}
                    required = ["content-security-policy", "x-content-type-options", "referrer-policy", "permissions-policy"]
                    if prepared["scheme"] == "https": required.append("strict-transport-security")
                    missing = [h for h in required if h not in headers]
                    details = {"status_code": response.status, "final_url": response.geturl(), "missing_security_headers": missing, "headers": dict(response.headers.items()), "manual_release_checklist": ["Confirm production debug mode is disabled", "Confirm secrets are not committed or served", "Verify logs and monitoring", "Test backup restoration", "Document rollback procedure", "Confirm DNS and production environment settings"]}
                    return {"status": "FAIL" if missing else "PASS", "summary": f"HTTP response received; {len(missing)} baseline security header(s) missing", "details": json.dumps(details, indent=2)}
            except Exception as exc:
                return {"status": "ERROR", "summary": "Deployment header check failed", "details": f"{type(exc).__name__}: {exc}"}
        raise ValueError(f"Task {task_id} is manual-only or unsupported in this build.")

    def _aggregate_tools(self, results, summary):
        statuses = [r.get("status", "error") for r in results]
        completed = sum(s == "completed" for s in statuses)
        failed = sum(s in ("error", "timeout", "unavailable") for s in statuses)
        status = "PASS" if results and failed == 0 else ("PARTIAL" if completed else "ERROR")
        return {"status": status, "summary": f"{summary}: {completed}/{len(results)} completed; {failed} failed/unavailable/timed out", "details": json.dumps(results, indent=2, ensure_ascii=False), "evidence": results}

    def _manual_checklist(self, task_id):
        if task_id == 8:
            return "Manual checks required: test login/logout; password reset; MFA if supported; session expiry; role boundaries; horizontal and vertical access control; CSRF protections; and ensure users cannot access another user's data. Use authorized test accounts only. Add evidence and save PASS/FAIL with the manual result controls."
        if task_id == 13:
            return "Manual checks required with application/database access: validate required fields and constraints; test transaction rollback; verify migrations on a staging copy; confirm user data isolation and least-privilege database access; test backup restoration; and check handling of malformed or duplicate records. Do not run destructive tests against production. Add evidence and save PASS/FAIL with the manual result controls."
        return "Manual review required."

    def finish_task(self, task_id, result):
        self.running = False
        status = result.get("status", "ERROR")
        self._set_task_result(task_id, status, result.get("summary", "Task finished"), result.get("details", ""), result.get("evidence", []), result.get("started_at"), result.get("duration_seconds"))
        self.status_label.set(f"Task {task_id:02d}: {status}")
        self.append_log(f"Task {task_id:02d} finished: {status} — {result.get('summary', '')}")
        self._continue_full_plan()

    def start_full_plan(self):
        if self.running:
            QMessageBox.information(self, "Task running", "Wait for the current task to finish first.")
            return
        if not self.auth_check.isChecked():
            QMessageBox.warning(self, "Authorization required", "Confirm ownership or explicit permission before running the full plan.")
            return
        try:
            validate_target(self.target_input.text().strip())
        except Exception as exc:
            QMessageBox.warning(self, "Invalid target", str(exc))
            return
        answer = QMessageBox.question(self, "Run full plan", "Run all 14 tasks sequentially? Some tasks require the internal browser, a source directory, optional tools or manual review. Tasks that cannot run will be marked BLOCKED; later tasks will continue. Network/web checks will send requests to the target.")
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.full_plan_queue = list(range(1, 15))
        self.append_log("Full plan queued: tasks 01–14, sequential execution.")
        self._continue_full_plan()

    def _continue_full_plan(self):
        if self.running or not self.full_plan_queue:
            if not self.full_plan_queue:
                self.status_label.set("Full plan finished")
            return
        task_id = self.full_plan_queue.pop(0)
        if task_id in (8, 13):
            self._set_task_result(task_id, "BLOCKED", "Manual application/data tests required", self._manual_checklist(task_id))
            QTimer.singleShot(0, self._continue_full_plan)
            return
        if task_id in (2, 12) and (not self.browser.url().isValid() or not self.browser.url().scheme()):
            self._set_task_result(task_id, "BLOCKED", "Open a page in the internal browser first", "Load the target in the Internal Browser tab to enable browser tests.")
            QTimer.singleShot(0, self._continue_full_plan)
            return
        if task_id == 7 and not any((self.opt_zap.isChecked(), self.opt_nikto.isChecked(), self.opt_nuclei.isChecked(), self.opt_waf.isChecked(), self.opt_httpx.isChecked(), self.opt_sslscan.isChecked())):
            self._set_task_result(7, "SKIPPED", "No optional web-security tools selected", "Select one or more web security checks to include Task 07.")
            QTimer.singleShot(0, self._continue_full_plan)
            return
        self.start_task(task_id)

    def apply_manual_result(self):
        task_id = self._selected_task_id()
        if task_id is None:
            QMessageBox.information(self, "Select task", "Select a task first.")
            return
        note = self.manual_evidence.text().strip()
        if not note:
            QMessageBox.warning(self, "Evidence required", "Add a short note describing the test and evidence before saving a manual result.")
            return
        status = self.manual_status.currentText()
        self._set_task_result(task_id, status, "Manual result recorded by operator", note, evidence=[{"manual": True, "note": note}])
        self.append_log(f"Manual status recorded for task {task_id:02d}: {status}")

    def browser_go(self):
        text = self.browser_url.text().strip()
        if not text:
            return
        if "://" not in text:
            text = "https://" + text
        self.browser.setUrl(QUrl(text))

    def browser_open_target(self):
        text = self.target_input.text().strip()
        if not text:
            QMessageBox.information(self, "Target missing", "Enter a target URL first.")
            return
        if "://" not in text:
            text = "https://" + text
        self.browser_url.setText(text)
        self.browser.setUrl(QUrl(text))
        self.main_tabs.setCurrentIndex(1)

    def browser_url_changed(self, url):
        self.browser_url.setText(url.toString())
        self.browser_events_seen = 0

    def browser_load_finished(self, ok):
        self.append_log(f"Browser page load {'completed' if ok else 'failed'}: {self.browser.url().toString()}")
        self.browser.page().runJavaScript(BROWSER_INSTALL_SCRIPT)

    def browser_back(self): self.browser.back()
    def browser_forward(self): self.browser.forward()
    def browser_reload(self): self.browser.reload()

    def collect_browser_events(self):
        if not self.browser.url().scheme():
            return
        def receive(events):
            if not isinstance(events, list):
                return
            new = events[self.browser_events_seen:]
            self.browser_events_seen = len(events)
            for event in new:
                kind = event.get("type", "browser-event")
                detail = event.get("detail", {})
                # Recorder intentionally stores field names/types, never field values.
                self.append_log(f"Browser event: {kind} {json.dumps(detail, ensure_ascii=False)}")
        self.browser_page.runJavaScript("window.__khatriEvents || []", receive)

    def export_json(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export JSON report", f"security-assessment-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json", "JSON files (*.json)")
        if not path: return
        report = {"application": APP_NAME, "exported_at": datetime.now().astimezone().isoformat(), "target": self.target_input.text().strip(), "authorization_confirmed": self.auth_check.isChecked(), "tasks": [self.results_by_task[i] for i in range(1, 15)], "execution_log": self.log_text.toPlainText(), "browser_url": self.browser.url().toString()}
        try:
            Path(path).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
            QMessageBox.information(self, "Export complete", f"Saved report to:\n{path}")
        except OSError as exc: QMessageBox.critical(self, "Export failed", str(exc))

    def export_html(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export HTML report", f"security-assessment-{datetime.now().strftime('%Y%m%d-%H%M%S')}.html", "HTML files (*.html)")
        if not path: return
        tasks = []
        for i in range(1, 15):
            item = self.results_by_task[i]
            tasks.append(f"<section><h2>{i:02d} — {html.escape(item['task'])}</h2><p><b>Status:</b> {html.escape(item['status'])}</p><p>{html.escape(item['summary'])}</p><pre>{html.escape(item['details'])}</pre></section>")
        document = "<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Security assessment</title><style>body{font:16px system-ui;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#222}section{border:1px solid #ddd;border-radius:8px;padding:1rem;margin:1rem 0}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f6f8fa;padding:1rem} </style><h1>Khatri's Security Assessor</h1><p>Target: " + html.escape(self.target_input.text().strip()) + "</p><p>Exported: " + html.escape(datetime.now().astimezone().isoformat()) + "</p>" + "".join(tasks) + "<section><h2>Execution log</h2><pre>" + html.escape(self.log_text.toPlainText()) + "</pre></section></html>"
        try:
            Path(path).write_text(document, encoding="utf-8")
            QMessageBox.information(self, "Export complete", f"Saved report to:\n{path}")
        except OSError as exc: QMessageBox.critical(self, "Export failed", str(exc))


def main():
    app = QApplication(sys.argv)
    window = SecurityAssessor()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
