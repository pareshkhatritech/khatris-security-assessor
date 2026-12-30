import os
import subprocess
from unittest.mock import MagicMock

import pytest

import network_scanner
from network_scanner import ScanError, scan_tcp_services


VALID_XML = b"""<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="Test Server" version="1.0"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed"/>
        <service name="http"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def make_pipe(data):
    read_fd, write_fd = os.pipe()
    if data:
        os.write(write_fd, data)
    os.close(write_fd)
    return os.fdopen(read_fd, "rb", buffering=0)


def prepare(monkeypatch, stdout_data, stderr_data=b"", returncode=0):
    process = MagicMock()
    process.stdout = make_pipe(stdout_data)
    process.stderr = make_pipe(stderr_data)
    process.wait.return_value = returncode
    process.terminate.return_value = None
    process.kill.return_value = None

    monkeypatch.setattr(
        network_scanner.shutil, "which", lambda _: "/usr/bin/nmap"
    )
    monkeypatch.setattr(
        network_scanner, "resolve_public_target", lambda _: "8.8.8.8"
    )
    monkeypatch.setattr(
        network_scanner.subprocess, "Popen", lambda *a, **k: process
    )
    return process


def test_successful_scan_returns_ports_and_summary(monkeypatch):
    prepare(monkeypatch, VALID_XML, b"Nmap scan complete\n")
    logs = []

    result = scan_tcp_services("example.com", log_callback=logs.append)

    assert result["target_ip"] == "8.8.8.8"
    assert result["status"] == "completed"
    assert result["started_at"]
    assert result["finished_at"]
    assert result["duration_seconds"] >= 0
    assert len(result["open_ports"]) == 1
    assert result["open_ports"][0]["port"] == "443"
    assert result["open_ports"][0]["service"] == "https"
    assert any("Command:" in line for line in logs)
    assert any("Nmap scan complete" in line for line in logs)


def test_malformed_xml_is_rejected(monkeypatch):
    prepare(monkeypatch, b"<not-valid-xml")

    with pytest.raises(ScanError, match="parse Nmap"):
        scan_tcp_services("example.com")


def test_nonzero_exit_includes_stderr(monkeypatch):
    prepare(monkeypatch, b"", b"Nmap permission error\n", returncode=2)

    with pytest.raises(ScanError, match="permission error"):
        scan_tcp_services("example.com")


def test_timeout_terminates_process(monkeypatch):
    process = MagicMock()
    process.stdout = MagicMock()
    process.stderr = MagicMock()
    process.wait.return_value = 0
    process.terminate.return_value = None
    process.kill.return_value = None

    monkeypatch.setattr(
        network_scanner.shutil, "which", lambda _: "/usr/bin/nmap"
    )
    monkeypatch.setattr(
        network_scanner, "resolve_public_target", lambda _: "8.8.8.8"
    )
    monkeypatch.setattr(
        network_scanner.subprocess, "Popen", lambda *a, **k: process
    )

    class TimeoutSelector:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def register(self, *args):
            pass

        def get_map(self):
            return {1: "stdout"}

        def select(self, timeout=None):
            return []

        def unregister(self, *args):
            pass

    monkeypatch.setattr(
        "selectors.DefaultSelector", TimeoutSelector
    )

    # Expire the 150-second deadline immediately.
    ticks = iter([0.0, 151.0])
    monkeypatch.setattr("time.monotonic", lambda: next(ticks))

    with pytest.raises(ScanError, match="timed out"):
        scan_tcp_services("example.com")

    process.terminate.assert_called_once()


def test_target_scope_failure_stops_scan(monkeypatch):
    monkeypatch.setattr(
        network_scanner,
        "resolve_public_target",
        MagicMock(
            side_effect=ScanError("Non-public IP addresses are blocked.")
        ),
    )

    with pytest.raises(ScanError, match="Non-public"):
        scan_tcp_services("example.com")
