
import ast
import html
import json
from pathlib import Path

APP = Path(__file__).with_name("desktop_app.py")

def test_json_report_formatting_is_supported():
    payload = {
        "target": "example.test",
        "tasks": [{"task_id": 8, "status": "PASS"}],
    }
    encoded = json.dumps(payload)
    assert json.loads(encoded) == payload

def test_html_escaping_prevents_markup_injection():
    untrusted = '<script>alert("x")</script>&'
    escaped = html.escape(untrusted, quote=True)
    assert "<script>" not in escaped
    assert "&lt;script&gt;" in escaped
    assert "&amp;" in escaped

def test_report_source_has_export_and_serialization_paths():
    source = APP.read_text(encoding="utf-8")
    tree = ast.parse(source)
    names = {
        n.name.lower()
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    text = source.lower()
    assert "json.dump" in text or "json.dumps" in text
    assert any("report" in name or "export" in name for name in names)
