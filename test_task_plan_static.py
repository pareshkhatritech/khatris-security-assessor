"""Static tests for the Qt app; these do not require Qt to be installed."""
import ast
from pathlib import Path


def test_desktop_app_compiles_and_declares_12_numbered_tasks():
    source = Path(__file__).with_name("desktop_app.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    task_assignment = next(
        node for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "TASKS" for target in node.targets)
    )
    tasks = ast.literal_eval(task_assignment.value)
    assert len(tasks) == 12
    assert [task[0] for task in tasks] == list(range(1, 13))
    assert all(len(task) == 3 for task in tasks)


def test_desktop_app_includes_independent_runner_browser_and_report_exports():
    source = Path(__file__).with_name("desktop_app.py").read_text(encoding="utf-8")
    for marker in (
        "def start_task(",
        "def start_full_plan(",
        "def _run_browser_audit(",
        "def collect_browser_events(",
        "def export_json(",
        "def export_html(",
        "class TaskBlockedError",
    ):
        assert marker in source


def test_original_tkinter_app_is_retained_for_rollback():
    assert Path(__file__).with_name("desktop_app_tkinter_legacy.py").is_file()


def test_full_plan_advances_after_browser_prerequisite_is_missing():
    source = Path(__file__).with_name("desktop_app.py").read_text(encoding="utf-8")
    assert 'Open a page in the internal browser first' in source
    assert 'QTimer.singleShot(0, self._continue_full_plan)' in source
    assert 'self._continue_full_plan()' in source


def test_stop_control_and_browser_recorder_are_present():
    source = Path(__file__).with_name("desktop_app.py").read_text(encoding="utf-8")
    for marker in (
        'QPushButton("Stop Task / Plan")',
        'def stop_running_task(self):',
        'request_cancel()',
        "document.addEventListener('input', fieldEvent, true)",
        "document.addEventListener('change', fieldEvent, true)",
        'def export_browser_recording(self):',
        'def clear_browser_recording(self):',
    ):
        assert marker in source


def test_blocked_tasks_report_real_prerequisite_and_queue_continues_after_start_error():
    source = Path(__file__).with_name("desktop_app.py").read_text(encoding="utf-8")
    assert "except TaskBlockedError as exc:" in source
    assert '"summary": str(exc)' in source
    assert "Full plan dispatching task" in source
    assert "continuing full plan." in source
    assert 'self._set_task_result(task_id, "ERROR", summary, str(exc))' in source


def test_task_5_marks_inapplicable_tls_checks_as_na_and_keeps_https_scan():
    source = Path(__file__).with_name("desktop_app.py").read_text(encoding="utf-8")
    tree = ast.parse(source)

    task_five = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Name)
        and node.test.left.id == "task_id"
        and any(
            isinstance(op, ast.Eq) and isinstance(value, ast.Constant)
            and value.value == 5
            for op, value in zip(node.test.ops, node.test.comparators)
        )
    )

    block = ast.get_source_segment(source, task_five)
    assert block is not None
    assert 'target["mode"] != "web" or target["scheme"] == "http"' in block
    assert '"status": "N/A"' in block
    assert "testssl" in block
    assert "sslscan" in block
    assert "_aggregate_tools(results," in block


def test_task_6_marks_raw_ip_domain_checks_not_applicable():
    source = Path(__file__).with_name("desktop_app.py").read_text(encoding="utf-8")
    tree = ast.parse(source)

    task_six = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Name)
        and node.test.left.id == "task_id"
        and any(
            isinstance(op, ast.Eq) and isinstance(value, ast.Constant)
            and value.value == 6
            for op, value in zip(node.test.ops, node.test.comparators)
        )
    )

    block = ast.get_source_segment(source, task_six)
    assert block is not None
    assert 'target["type"] == "ip"' in block
    assert "gethostbyaddr" in block
    assert '"status": "PARTIAL"' in block
    assert "domain_record_checks" in block
    assert '"dnsrecon"' in block or '"dnsrecon",' in block


def test_challenge_pages_are_blocked_before_browser_audit_results_are_reported():
    source = Path(__file__).with_name("desktop_app.py").read_text(encoding="utf-8")
    for marker in (
        "vercel security checkpoint",
        "challengeIndicators",
        'status = "BLOCKED"',
        "Browser audit blocked by a security challenge",
    ):
        assert marker in source


def test_submit_inputs_with_values_are_recognized_as_named_controls():
    source = Path(__file__).with_name("desktop_app.py").read_text(encoding="utf-8")
    assert "Submit and button inputs expose their non-empty value" in source
    assert "hasText(e.value)" in source
    assert "['submit', 'button', 'reset']" in source


def test_accessibility_audit_checks_placeholder_and_svg_names():
    source = Path(__file__).with_name("desktop_app.py").read_text(encoding="utf-8")
    assert "hasText(e.getAttribute('placeholder'))" in source
    assert "svg.getAttribute('aria-label')" in source
    assert "svg.querySelector('title')" in source


def test_task_8_does_not_claim_login_logout_were_tested_by_http_probes():
    source = Path(__file__).with_name("desktop_app.py").read_text(encoding="utf-8")
    tree = ast.parse(source)

    task_eight = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Name)
        and node.test.left.id == "task_id"
        and any(
            isinstance(op, ast.Eq)
            and isinstance(value, ast.Constant)
            and value.value == 8
            for op, value in zip(node.test.ops, node.test.comparators)
        )
    )

    task_block = ast.get_source_segment(source, task_eight)
    assert task_block is not None
    assert "_run_threaded_task(task_id" in task_block

    # These safeguards are in the worker's Task 08 implementation,
    # which is outside the task-dispatch branch.
    assert '"Valid login"' in source
    assert '"Server-side JWT invalidation after logout"' in source
    assert '"HTTP authentication probes use read-only GET requests."' in source
    assert '"No passwords or real tokens were collected or stored."' in source
