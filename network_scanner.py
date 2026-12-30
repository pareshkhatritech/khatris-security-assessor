import ipaddress
import os
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET


class ScanError(RuntimeError):
    """Raised when a network scan cannot safely run."""


def resolve_public_target(hostname):
    """
    Resolve a target and return one validated public IPv4 address.
    Reject private, reserved, and non-global destinations.
    """
    hostname = hostname.strip().rstrip(".").lower()

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None

    allow_loopback = os.environ.get("KHATRI_ALLOW_LOCAL_TESTS") == "1"

    if address is not None:
        if not isinstance(address, ipaddress.IPv4Address):
            raise ScanError("This initial scanner supports IPv4 only.")
        if not address.is_global and not (
            address.is_loopback and allow_loopback
        ):
            raise ScanError("Non-public IP addresses are blocked.")
        return str(address)

    if not hostname or "/" in hostname or ":" in hostname:
        raise ScanError("Enter a valid hostname or IPv4 address.")

    try:
        answers = socket.getaddrinfo(
            hostname,
            None,
            family=socket.AF_INET,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise ScanError(f"DNS resolution failed: {exc}") from exc

    addresses = sorted({item[4][0] for item in answers})

    if not addresses:
        raise ScanError("The hostname did not resolve to an IPv4 address.")

    parsed_addresses = [ipaddress.ip_address(item) for item in addresses]

    # Fail closed if DNS returns an address outside the permitted scope.
    if any(
        not address.is_global
        and not (address.is_loopback and allow_loopback)
        for address in parsed_addresses
    ):
        raise ScanError(
            "DNS returned a non-public address; the scan was blocked."
        )

    # Pin the scan to the exact IP that was checked.
    return str(parsed_addresses[0])


from task_control import cancel_requested, register_process, unregister_process, terminate_process


def scan_tcp_services(hostname, log_callback=None):
    """
    Scan the top 20 TCP ports with lightweight service detection.
    Stream Nmap progress while retaining XML output for parsing.
    Requires explicit authorization from the operator.
    """
    import datetime
    import os
    import selectors
    import shlex
    import time

    def log(message):
        if log_callback:
            timestamp = datetime.datetime.now().astimezone().isoformat(
                timespec="seconds"
            )
            for line in str(message).splitlines() or [""]:
                log_callback(f"[{timestamp}] {line}")

    # Enforce target scope before checking local tool availability. This keeps
    # the scope guard independently testable and fails closed on unsafe targets.
    target_ip = resolve_public_target(hostname)

    nmap = shutil.which("nmap")
    if not nmap:
        raise ScanError("Nmap is not installed or is not on PATH.")

    command = [
        nmap,
        "-n",
        "-sT",
        "-sV",
        "--version-light",
        "--top-ports", "20",
        "-T2",
        "--host-timeout", "120s",
        "-oX", "-",
        target_ip,
    ]

    timeout = 150
    started_at = datetime.datetime.now().astimezone().isoformat(
        timespec="seconds"
    )
    started = time.monotonic()
    process = None
    xml_output = bytearray()
    stderr_buffer = bytearray()
    stderr_output = bytearray()
    timed_out = False

    log("Nmap scan starting.")
    log(f"Validated target IP: {target_ip}")
    log(f"Timeout: {timeout} seconds")
    log(f"Command: {shlex.join(command)}")

    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        register_process(process)

        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")

            while selector.get_map():
                if cancel_requested():
                    log("CANCELLED: stopping Nmap process at operator request.")
                    terminate_process(process)
                    unregister_process(process)
                    raise ScanError("Task cancelled by operator.")
                remaining = timeout - (time.monotonic() - started)
                if remaining <= 0:
                    timed_out = True
                    break

                ready = selector.select(timeout=min(remaining, 1.0))

                for key, _ in ready:
                    chunk = os.read(key.fileobj.fileno(), 4096)

                    if not chunk:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                        continue

                    if key.data == "stdout":
                        # Standard output contains XML; don't log it as progress.
                        xml_output.extend(chunk)
                    else:
                        stderr_output.extend(chunk)
                        stderr_buffer.extend(chunk)
                        while b"\n" in stderr_buffer:
                            line, _, rest = stderr_buffer.partition(b"\n")
                            stderr_buffer = bytearray(rest)
                            decoded = line.decode("utf-8", errors="replace").strip()
                            if decoded:
                                log(f"Nmap: {decoded}")

            if stderr_buffer:
                decoded = stderr_buffer.decode(
                    "utf-8", errors="replace"
                ).strip()
                if decoded:
                    log(f"Nmap: {decoded}")

        if timed_out:
            log(f"TIMEOUT: Nmap exceeded {timeout} seconds; stopping process.")
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            unregister_process(process)
            raise ScanError(f"Scan timed out after {timeout} seconds.")

        returncode = process.wait()
        unregister_process(process)
        elapsed = round(time.monotonic() - started, 1)

        if returncode != 0:
            detail = bytes(stderr_output).decode(
                "utf-8", errors="replace"
            ).strip()
            if not detail:
                detail = bytes(xml_output).decode(
                    "utf-8", errors="replace"
                ).strip()
            if not detail:
                detail = "Nmap returned an error without diagnostic text."
            log(
                f"ERROR: Nmap exited with code {returncode} "
                f"after {elapsed} seconds."
            )
            raise ScanError(detail[:1000])

        try:
            root = ET.fromstring(xml_output)
        except ET.ParseError as exc:
            log("ERROR: Nmap XML output could not be parsed.")
            raise ScanError("Could not parse Nmap's XML output.") from exc

        host = root.find("host")
        if host is None:
            raise ScanError("Nmap returned no host result.")

        status = host.find("status")
        if status is not None and status.get("state") != "up":
            raise ScanError("The target did not respond as up.")

        results = []
        ports = host.find("ports")
        if ports is not None:
            for port in ports.findall("port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue

                service = port.find("service")
                results.append({
                    "port": port.get("portid", ""),
                    "protocol": port.get("protocol", ""),
                    "service": (
                        service.get("name", "unknown")
                        if service is not None else "unknown"
                    ),
                    "product": (
                        service.get("product", "")
                        if service is not None else ""
                    ),
                    "version": (
                        service.get("version", "")
                        if service is not None else ""
                    ),
                })

        finished_at = datetime.datetime.now().astimezone().isoformat(
            timespec="seconds"
        )
        log(f"Nmap finished successfully in {elapsed} seconds.")
        log(f"Open TCP ports reported: {len(results)}")

        return {
            "target_ip": target_ip,
            "open_ports": results,
            "status": "completed",
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_seconds": elapsed,
        }

    except subprocess.TimeoutExpired as exc:
        raise ScanError(f"Scan timed out after {timeout} seconds.") from exc
    except OSError as exc:
        log(f"ERROR: Could not execute Nmap: {exc}")
        raise ScanError(f"Could not start Nmap: {exc}") from exc
    finally:
        if process is not None:
            for pipe in (process.stdout, process.stderr):
                if pipe and not pipe.closed:
                    pipe.close()
        log("Nmap scan process ended.")
