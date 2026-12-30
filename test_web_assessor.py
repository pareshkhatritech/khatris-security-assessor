import json
from pathlib import Path

import web_assessor


def test_zap_generates_report_and_uses_supported_command(monkeypatch):
    calls = []

    def fake_prepare_url(raw_url):
        return {
            "url": "https://example.com/",
            "hostname": "example.com",
            "scheme": "https",
            "port": 443,
        }

    def fake_run_tool(name, command, timeout=180, log_callback=None):
        calls.append((name, command, timeout))

        # Only inspect the plan for the ZAP autorun command.
        if "-autorun" not in command:
            return {
                "tool": name,
                "status": "completed",
                "output": "Mocked success",
                "returncode": 0,
            }

        plan_path = Path(command[command.index("-autorun") + 1])
        plan = plan_path.read_text(encoding="utf-8")

        assert "display: false" not in plan
        assert "template: traditional-json" in plan
        assert "-lowmem" not in command

        # Simulate a successful ZAP report-generation run.
        report_dir = Path(
            json.loads(
                plan.split("reportDir: ", 1)[1].splitlines()[0]
            )
        )
        report_dir.mkdir(parents=True, exist_ok=True)
        (report_dir / "zap-report.json").write_text(
            '{"site": [], "alerts": []}',
            encoding="utf-8",
        )

        return {
            "tool": name,
            "status": "completed",
            "output": "Automation plan succeeded!",
            "returncode": 0,
        }

    monkeypatch.setattr(web_assessor, "prepare_url", fake_prepare_url)
    monkeypatch.setattr(web_assessor, "run_tool", fake_run_tool)

    result = web_assessor.assess_website(
        "https://example.com/",
        include_zap=True,
    )

    zap_results = [
        item for item in result["results"]
        if item["tool"] == "OWASP ZAP passive baseline-style assessment"
    ]

    assert len(zap_results) == 1
    assert zap_results[0]["status"] == "completed"
    assert "Generated ZAP JSON report:" in zap_results[0]["output"]
    assert json.loads(
        zap_results[0]["output"].split(
            "Generated ZAP JSON report:\n", 1
        )[1]
    ) == {"site": [], "alerts": []}

    zap_calls = [
        call for call in calls
        if call[0] == "OWASP ZAP passive baseline-style assessment"
    ]
    assert len(zap_calls) == 1

    zap_command = zap_calls[0][1]
    assert zap_command[:3] == ["zaproxy", "-cmd", "-silent"]
    assert zap_command[3] == "-autorun"
