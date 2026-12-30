import ipaddress
import re
import os
from urllib.parse import urlsplit


class TargetValidationError(ValueError):
    """Raised when a target is invalid or outside the permitted scope."""


def validate_target(raw_target):
    target = (raw_target or "").strip()

    if not target:
        raise TargetValidationError("Please enter a target.")

    if len(target) > 2048:
        raise TargetValidationError("Target is too long.")

    if any(ord(char) < 32 for char in target):
        raise TargetValidationError("Control characters are not allowed.")

    # Determine whether the input is a URL or a bare hostname/IP.
    if "://" in target:
        try:
            parsed = urlsplit(target)
            scheme = parsed.scheme.lower()
            hostname = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise TargetValidationError("Malformed URL or port.") from exc

        if scheme not in ("http", "https"):
            raise TargetValidationError(
                "Only HTTP and HTTPS URLs are supported."
            )

        if not hostname:
            raise TargetValidationError("URL must contain a hostname.")

        if parsed.username is not None or parsed.password is not None:
            raise TargetValidationError(
                "URLs containing embedded credentials are not allowed."
            )

        if port is not None and not 1 <= port <= 65535:
            raise TargetValidationError("Invalid port number.")

        mode = "web"

    else:
        if any(char in target for char in "/?#@"):
            raise TargetValidationError(
                "Enter a bare hostname/IP or a complete HTTP(S) URL."
            )

        hostname = target
        scheme = None
        port = None
        mode = "network"

    hostname = hostname.rstrip(".").lower()

    if not hostname:
        raise TargetValidationError("Hostname is empty.")

    # If the hostname is an IP address, permit only globally
    # routable addresses in this initial version.
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None

    if address is not None:
        allow_loopback = os.environ.get("KHATRI_ALLOW_LOCAL_TESTS") == "1"
        if not address.is_global and not (
            address.is_loopback and allow_loopback
        ):
            raise TargetValidationError(
                "Non-public IP addresses are blocked by default."
            )

        target_type = "ip"

    else:
        if hostname == "localhost" or "." not in hostname:
            raise TargetValidationError(
                "Enter a fully qualified hostname or public IP address."
            )

        labels = hostname.split(".")

        for label in labels:
            if (
                not label
                or len(label) > 63
                or not re.fullmatch(
                    r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                    label
                )
            ):
                raise TargetValidationError(
                    "Hostname format is invalid."
                )

        if len(hostname) > 253:
            raise TargetValidationError("Hostname is too long.")

        target_type = "hostname"

    return {
        "target": target,
        "hostname": hostname,
        "type": target_type,
        "mode": mode,
        "scheme": scheme,
        "port": port,
    }
