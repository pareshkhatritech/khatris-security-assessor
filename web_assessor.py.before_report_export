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
        deadline = time.monotonic() + timeout
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)

            while selector.get_map():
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


def assess_website(raw_url, include_nikto=False, include_nuclei=False, log_callback=None):
    """
    Run a sequential website assessment against an authorized public target.

    Nikto and Nuclei checks are opt-in because they generate additional
    requests. Nuclei is limited to selected misconfiguration-related tags.
    """
    target = prepare_url(raw_url)
    url = target["url"]
    results = []

    def run_tool_with_log(name, command, timeout=180):
        return run_tool(
            name, command, timeout=timeout, log_callback=log_callback
        )

    # Technology fingerprinting.
    results.append(run_tool_with_log(
        "WhatWeb",
        ["whatweb", "--color=never", url],
        timeout=90,
    ))

    # TLS assessment only applies to HTTPS.
    if target["scheme"] == "https":
        tls_target = target["hostname"]
        if target["port"] != 443:
            tls_target += f":{target['port']}"

        results.append(run_tool_with_log(
            "testssl.sh",
            ["testssl", "--fast", "--warnings", "batch", tls_target],
            timeout=300,
        ))

    if include_nikto:
        results.append(run_tool_with_log(
            "Nikto",
            [
                "nikto",
                "-host", url,
                "-nointeractive",
                "-maxtime", "180s",
            ],
            timeout=210,
        ))

    if include_nuclei:
        results.append(run_tool_with_log(
            "Nuclei",
            [
                "nuclei",
                "-u", url,
                "-tags", "misconfig,headers,ssl",
                "-severity", "info,low,medium,high,critical",
                "-rate-limit", "5",
                "-retries", "1",
                "-timeout", "5",
                "-no-interactsh",
                "-jsonl",
            ],
            timeout=300,
        ))

    return {
        "target": url,
        "hostname": target["hostname"],
        "results": results,
    }
