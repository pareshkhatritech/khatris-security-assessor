import shutil
import subprocess
import shlex
from datetime import datetime
from urllib.parse import urlsplit

from target_validator import validate_target, TargetValidationError
from network_scanner import resolve_public_target, ScanError


class WebAssessmentError(RuntimeError):
    """Raised when website assessment cannot safely proceed."""


def prepare_url(raw_url):
    """Validate an HTTP(S) target and reject non-public destinations."""
    try:
        result = validate_target(raw_url)
    except TargetValidationError as exc:
        raise WebAssessmentError(str(exc)) from exc

    if result["mode"] != "web":
        raise WebAssessmentError(
            "Enter a complete URL beginning with http:// or https://."
        )

    hostname = result["hostname"]

    try:
        resolve_public_target(hostname)
    except ScanError as exc:
        raise WebAssessmentError(str(exc)) from exc

    # Preserve the supplied URL path and port for web tools.
    parsed = urlsplit(result["target"])
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc

    if not netloc:
        raise WebAssessmentError("The URL has no valid network location.")

    return {
        "url": f"{scheme}://{netloc}{parsed.path or '/'}"
               + (f"?{parsed.query}" if parsed.query else ""),
        "hostname": hostname,
        "scheme": scheme,
        "port": result["port"] or (443 if scheme == "https" else 80),
    }


from task_control import cancel_requested, register_process, unregister_process, terminate_process


def run_tool(name, command, timeout=180, log_callback=None):
    """Run a tool and stream output to the execution log."""
    import codecs
    import os
    import selectors
    import time

    def log(message):
        if log_callback:
            log_callback(message)

    started = datetime.now().astimezone().isoformat(timespec="seconds")
    log(
        f"[{started}] STARTED: {name}\n"
        f"Command: {shlex.join(command)}\n"
        f"Timeout: {timeout} seconds\n"
        "--- Live output ---\n"
    )

    if not shutil.which(command[0]):
        message = f"Required command not found: {command[0]}"
        log(message + f"\nFINISHED: {name} (unavailable)\n")
        return {"tool": name, "status": "unavailable", "output": message}

    output_parts = []
    process = None
    status = "error"
    returncode = None

    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        register_process(process)
        deadline = time.monotonic() + timeout
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)

            while selector.get_map():
                if cancel_requested():
                    terminate_process(process)
                    status = "cancelled"
                    note = "\nTask cancellation requested; process stopped.\n"
                    output_parts.append(note)
                    log(note)
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)

                for key, _ in selector.select(min(0.5, remaining)):
                    chunk = os.read(key.fileobj.fileno(), 4096)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue

                    text = decoder.decode(chunk)
                    if text:
                        output_parts.append(text)
                        log(text)

        tail = decoder.decode(b"", final=True)
        if tail:
            output_parts.append(tail)
            log(tail)

        if status != "cancelled":
            returncode = process.wait(timeout=max(0.1, deadline - time.monotonic()))
            status = "completed" if returncode == 0 else "error"

    except subprocess.TimeoutExpired:
        status = "timeout"
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

        note = f"\nTool exceeded the {timeout}-second timeout.\n"
        output_parts.append(note)
        log(note)
        returncode = process.returncode if process else None

    except OSError as exc:
        note = f"\nCould not run tool: {exc}\n"
        output_parts.append(note)
        log(note)
        returncode = process.returncode if process else None

    finally:
        if process:
            unregister_process(process)
        if process and process.stdout:
            process.stdout.close()

    output = "".join(output_parts).strip() or "(No output)"
    result = {
        "tool": name,
        "status": status,
        "output": output[:30000],
    }
    if returncode is not None:
        result["returncode"] = returncode

    log(
        f"\nFINISHED: {name}\n"
        f"Status: {status}\n"
        f"Exit code: {returncode if returncode is not None else 'not available'}\n"
        "--- End tool output ---\n"
    )
    return result


def assess_website(
    raw_url,
    include_nikto=False,
    include_nuclei=False,
    log_callback=None,
    include_wafw00f=False,
    include_httpx=False,
    include_sslscan=False,
    include_dnsrecon=False,
    include_zap=False,
):
    """Run selected checks sequentially against an authorized public target."""
    import json
    import tempfile
    from pathlib import Path

    target = prepare_url(raw_url)
    url = target["url"]
    hostname = target["hostname"]
    results = []

    def run_tool_with_log(name, command, timeout=180):
        return run_tool(
            name, command, timeout=timeout, log_callback=log_callback
        )

    # Existing technology fingerprinting.
    results.append(run_tool_with_log(
        "WhatWeb",
        ["whatweb", "--color=never", url],
        timeout=90,
    ))

    if include_wafw00f:
        results.append(run_tool_with_log(
            "WAFW00F",
            ["wafw00f", "-r", url],
            timeout=60,
        ))

    if include_httpx:
        results.append(run_tool_with_log(
            "ProjectDiscovery HTTPX",
            [
                "httpx-toolkit", "-u", url,
                "-sc", "-title", "-server", "-td",
                "-timeout", "8", "-rl", "2", "-silent",
            ],
            timeout=45,
        ))

    if target["scheme"] == "https":
        tls_target = hostname
        if target["port"] != 443:
            tls_target += f":{target['port']}"

        # Existing TLS assessment.
        results.append(run_tool_with_log(
            "testssl.sh",
            ["testssl", "--fast", "--warnings", "batch", tls_target],
            timeout=180,
        ))

        if include_sslscan:
            results.append(run_tool_with_log(
                "SSLScan",
                [
                    "sslscan", "--ipv4", "--no-colour",
                    f"--sni-name={hostname}", tls_target,
                ],
                timeout=90,
            ))
    elif include_sslscan:
        results.append({
            "tool": "SSLScan",
            "status": "unavailable",
            "output": "SSLScan was skipped: the supplied URL uses HTTP, not HTTPS.",
        })

    if include_dnsrecon:
        # Standard DNS record checks only; no brute-force enumeration.
        results.append(run_tool_with_log(
            "DNSRecon",
            [
                "dnsrecon", "-d", hostname, "-t", "std",
                "--threads", "2", "--lifetime", "2",
            ],
            timeout=60,
        ))

    if include_zap:
        # Automation Framework plan: spider plus passive scan wait and report.
        # No active scan job is included. This is a passive baseline-style
        # workflow, not the official zap-baseline.py script.
        with tempfile.TemporaryDirectory(prefix="khatri-zap-") as tmp:
            tmp_path = Path(tmp)
            report_path = tmp_path / "zap-report.json"
            plan_path = tmp_path / "plan.yaml"

            quoted_url = json.dumps(url)
            quoted_report_dir = json.dumps(str(tmp_path))
            plan = (
                "env:\n"
                "  contexts:\n"
                "    - name: Default Context\n"
                "      urls:\n"
                f"        - {quoted_url}\n"
                "jobs:\n"
                "  - type: spider\n"
                "    parameters:\n"
                "      context: Default Context\n"
                f"      url: {quoted_url}\n"
                "      maxDuration: 2\n"
                "  - type: passiveScan-wait\n"
                "    parameters:\n"
                "      maxDuration: 2\n"
                "  - type: report\n"
                "    parameters:\n"
                "      template: traditional-json\n"
                f"      reportDir: {quoted_report_dir}\n"
                "      reportFile: zap-report.json\n"
                "      reportTitle: Khatri Security Assessor Passive Report\n"

            )
            plan_path.write_text(plan, encoding="utf-8")

            zap_result = run_tool_with_log(
                "OWASP ZAP passive baseline-style assessment",
                [
                    "zaproxy", "-cmd", "-silent",
                    "-autorun", str(plan_path),
                ],
                timeout=180,
            )

            if zap_result["status"] == "completed":
                if report_path.is_file():
                    zap_result["output"] += (
                        "\n\nGenerated ZAP JSON report:\n"
                        + report_path.read_text(
                            encoding="utf-8", errors="replace"
                        )[:20000]
                    )
                else:
                    zap_result["status"] = "partial"
                    zap_result["output"] += (
                        "\nZAP exited successfully, but the expected report "
                        "file was not generated. Results may be incomplete."
                    )
            results.append(zap_result)

    if include_nikto:
        results.append(run_tool_with_log(
            "Nikto",
            [
                "nikto", "-host", url,
                "-nointeractive", "-maxtime", "120s",
            ],
            timeout=150,
        ))

    if include_nuclei:
        results.append(run_tool_with_log(
            "Nuclei",
            [
                "nuclei", "-u", url,
                "-tags", "misconfig,headers,ssl",
                "-severity", "info,low,medium,high,critical",
                "-rate-limit", "2",
                "-retries", "1",
                "-timeout", "5",
                "-no-interactsh",
                "-jsonl",
            ],
            timeout=180,
        ))

    return {
        "target": url,
        "hostname": hostname,
        "results": results,
    }
