import ipaddress
import socket
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

from target_validator import validate_target, TargetValidationError


def _rdap_entity_names(entities):
    names = []

    for entity in entities or []:
        roles = entity.get("roles", [])
        vcard = entity.get("vcardArray", [])

        if "registrar" not in roles and "registrant" not in roles:
            continue

        if len(vcard) > 1:
            for field in vcard[1]:
                if len(field) >= 4 and field[0] == "fn" and field[3]:
                    names.append(str(field[3]))

        if entity.get("handle"):
            names.append(str(entity["handle"]))

    return list(dict.fromkeys(names))


def _rdap_summary(ip_or_domain):
    try:
        ipaddress.ip_address(ip_or_domain)
        kind = "ip"
    except ValueError:
        kind = "domain"

    try:
        response = requests.get(
            f"https://rdap.org/{kind}/{ip_or_domain}",
            timeout=4,
            headers={"Accept": "application/rdap+json"},
        )
        if response.status_code != 200:
            return f"RDAP registration lookup unavailable (HTTP {response.status_code})."

        data = response.json()
    except (requests.RequestException, ValueError):
        return "RDAP registration lookup unavailable."

    lines = []

    if kind == "domain":
        lines.append(f"Registered domain: {data.get('ldhName', ip_or_domain)}")

        for event in data.get("events", []):
            action = event.get("eventAction", "")
            date = event.get("eventDate", "")
            if action and date:
                lines.append(f"{action}: {date}")

        nameservers = [
            item.get("ldhName", "")
            for item in data.get("nameservers", [])
            if item.get("ldhName")
        ]
        if nameservers:
            lines.append("Nameservers: " + ", ".join(nameservers[:8]))

        entities = _rdap_entity_names(data.get("entities"))
        if entities:
            lines.append("Registrar/registration entity: " + ", ".join(entities[:8]))
        else:
            lines.append("Registrar/registrant name: not publicly available")

    else:
        lines.append(f"IP network name: {data.get('name', 'Not provided')}")
        lines.append(f"Network handle: {data.get('handle', 'Not provided')}")
        lines.append(
            "Address range: "
            f"{data.get('startAddress', '?')} – {data.get('endAddress', '?')}"
        )
        lines.append(f"Country: {data.get('country', 'Not provided')}")

        entities = _rdap_entity_names(data.get("entities"))
        if entities:
            lines.append("Network registration entity: " + ", ".join(entities[:8]))

    return "\n".join(lines)


def get_target_details(raw_target):
    checked = validate_target(raw_target)
    hostname = checked["hostname"]

    lines = [
        "TARGET INFORMATION",
        f"Lookup time (UTC): {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"Input: {checked['target']}",
        f"Hostname / IP: {hostname}",
        f"Target type: {checked['type']}",
        f"Mode: {checked['mode']}",
        f"URL scheme: {checked['scheme'] or 'not supplied'}",
        f"Port: {checked['port'] or 'default / not specified'}",
    ]

    try:
        address = ipaddress.ip_address(hostname)
        addresses = [str(address)]
    except ValueError:
        try:
            records = socket.getaddrinfo(
                hostname,
                None,
                type=socket.SOCK_STREAM,
            )
            addresses = sorted({item[4][0] for item in records})
        except socket.gaierror as exc:
            addresses = []
            lines.append(f"DNS lookup error: {exc}")

    if addresses:
        lines.append("Resolved IP addresses: " + ", ".join(addresses))

        for item in addresses:
            address = ipaddress.ip_address(item)
            scope = "public/global" if address.is_global else "private or non-global"
            lines.append(f"IP scope ({item}): {scope}")

        # Do not query public registration services for non-public addresses,
        # and do not present registration data as the website owner's identity.
        public_addresses = [
            item for item in addresses
            if ipaddress.ip_address(item).is_global
        ]

        if len(public_addresses) == len(addresses) and public_addresses:
            lines.append("")
            lines.append("REGISTRATION INFORMATION")
            # Domain URLs use domain registration; literal IPs use IP RDAP.
            lookup_value = hostname
            lines.append(_rdap_summary(lookup_value))
        else:
            lines.append("")
            lines.append(
                "Registration lookup skipped because one or more resolved "
                "addresses are non-public."
            )

    if checked["type"] == "ip":
        try:
            reverse_name, aliases, _ = socket.gethostbyaddr(hostname)
            lines.append("")
            lines.append("REVERSE DNS")
            lines.append(f"PTR hostname: {reverse_name}")
            if aliases:
                lines.append("Aliases: " + ", ".join(aliases))
        except (socket.herror, socket.gaierror):
            lines.append("")
            lines.append("Reverse DNS: no PTR record found.")

    lines.extend([
        "",
        "NOTE: DNS and registration records do not prove who operates "
        "the website. Hosting and privacy services may appear instead.",
    ])

    return "\n".join(lines)
