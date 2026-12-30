import queue
import threading
import tkinter as tk
import json
import html
from datetime import datetime
from tkinter import ttk, messagebox, filedialog

from target_validator import validate_target, TargetValidationError
from network_scanner import scan_tcp_services, ScanError
from web_assessor import assess_website, WebAssessmentError
from target_info import get_target_details


class SecurityAssessor:
    def __init__(self, root):
        self.root = root
        self.root.title("Khatri's Security Assessor")
        self.root.geometry("1000x700")
        self.root.minsize(760, 540)

        self.target = tk.StringVar()
        self.authorized = tk.BooleanVar(value=False)
        self.use_nikto = tk.BooleanVar(value=False)
        self.use_nuclei = tk.BooleanVar(value=False)
        self.use_wafw00f = tk.BooleanVar(value=False)
        self.use_httpx = tk.BooleanVar(value=False)
        self.use_sslscan = tk.BooleanVar(value=False)
        self.use_dnsrecon = tk.BooleanVar(value=False)
        self.use_zap = tk.BooleanVar(value=False)

        self.events = queue.Queue()
        self.scanning = False

        self.build_interface()
        self.root.after(100, self.process_events)

    def build_interface(self):
        container = ttk.Frame(self.root, padding=18)
        container.pack(fill="both", expand=True)

        ttk.Label(
            container,
            text="Khatri's Security Assessor",
            font=("Sans", 20, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            container,
            text="Desktop network and website security assessment",
        ).pack(anchor="w", pady=(4, 14))

        ttk.Label(
            container,
            text="Target URL, hostname, or IPv4 address:",
        ).pack(anchor="w")

        ttk.Entry(
            container,
            textvariable=self.target,
        ).pack(fill="x", pady=6)

        ttk.Checkbutton(
            container,
            text="I own this target or have explicit permission to assess it",
            variable=self.authorized,
        ).pack(anchor="w", pady=6)

        options = ttk.LabelFrame(
            container,
            text="Optional website checks",
            padding=8,
        )
        options.pack(fill="x", pady=8)

        ttk.Checkbutton(
            options,
            text="Nikto — additional web server checks",
            variable=self.use_nikto,
        ).pack(anchor="w")

        ttk.Checkbutton(
            options,
            text="Nuclei — selected vulnerability and misconfiguration templates",
            variable=self.use_nuclei,
        ).pack(anchor="w")
        ttk.Checkbutton(options, text="WAFW00F — WAF detection",
                        variable=self.use_wafw00f).pack(anchor="w")
        ttk.Checkbutton(options, text="ProjectDiscovery HTTPX — HTTP details",
                        variable=self.use_httpx).pack(anchor="w")
        ttk.Checkbutton(options, text="SSLScan — TLS and cipher checks (HTTPS)",
                        variable=self.use_sslscan).pack(anchor="w")
        ttk.Checkbutton(options, text="DNSRecon — standard DNS records only",
                        variable=self.use_dnsrecon).pack(anchor="w")
        ttk.Checkbutton(options, text="OWASP ZAP — passive baseline-style check",
                        variable=self.use_zap).pack(anchor="w")

        buttons = ttk.Frame(container)
        buttons.pack(fill="x", pady=8)

        self.validate_button = ttk.Button(
            buttons,
            text="Validate Target",
            command=self.validate,
        )
        self.validate_button.pack(side="left", padx=(0, 6))

        self.network_button = ttk.Button(
            buttons,
            text="Scan TCP Services",
            command=self.start_network_scan,
        )
        self.network_button.pack(side="left", padx=6)

        self.web_button = ttk.Button(
            buttons,
            text="Website Assessment",
            command=self.start_web_scan,
        )
        self.web_button.pack(side="left", padx=6)

        self.clear_button = ttk.Button(
            buttons,
            text="Clear Results",
            command=self.clear_results,
        )
        self.clear_button.pack(side="left", padx=6)

        self.export_button = ttk.Button(
            buttons,
            text="Export Report",
            command=self.export_report,
        )
        self.export_button.pack(side="left", padx=6)

        self.export_html_button = ttk.Button(
            buttons,
            text="Export HTML",
            command=self.export_html_report,
        )
        self.export_html_button.pack(side="left", padx=6)

        self.status = tk.StringVar(value="Ready")
        ttk.Label(
            container,
            textvariable=self.status,
        ).pack(anchor="w", pady=4)

        # Separate tabs for assessment findings and tool execution details.
        self.notebook = ttk.Notebook(container)
        self.notebook.pack(fill="both", expand=True, pady=(8, 0))

        results_tab = ttk.Frame(self.notebook)
        log_tab = ttk.Frame(self.notebook)

        self.notebook.add(results_tab, text="Assessment Results")
        self.notebook.add(log_tab, text="Execution Log")

        self.results = tk.Text(
            results_tab,
            height=20,
            wrap="word",
            state="disabled",
        )
        results_scroll = ttk.Scrollbar(
            results_tab, orient="vertical", command=self.results.yview
        )
        self.results.configure(yscrollcommand=results_scroll.set)
        results_scroll.pack(side="right", fill="y")
        self.results.pack(side="left", fill="both", expand=True)

        self.execution_log = tk.Text(
            log_tab,
            height=20,
            wrap="word",
            state="disabled",
        )
        log_scroll = ttk.Scrollbar(
            log_tab, orient="vertical", command=self.execution_log.yview
        )
        self.execution_log.configure(yscrollcommand=log_scroll.set)
        log_scroll.pack(side="right", fill="y")
        self.execution_log.pack(side="left", fill="both", expand=True)

        self.write_result(
            "Application ready.\n\n"
            "1. Enter a target you are authorized to assess.\n"
            "2. Confirm authorization.\n"
            "3. Validate the target.\n"
            "4. Choose a network scan or website assessment.\n\n"
            "Website checks run sequentially. Nikto and Nuclei "
            "are optional and may generate additional requests.\n"
            "This application does not automatically exploit findings."
        )

    def write_result(self, text):
        """Append to the session report instead of replacing earlier results."""
        self.results.configure(state="normal")
        self.results.insert("end", text.rstrip() + "\n\n")
        self.results.see("end")
        self.results.configure(state="disabled")

    def write_execution_log(self, text):
        """Append text to the read-only execution log."""
        self.execution_log.configure(state="normal")
        self.execution_log.insert("end", text.rstrip() + "\n\n")
        self.execution_log.see("end")
        self.execution_log.configure(state="disabled")

    def log_activity(self, message):
        """Record a timestamped application activity."""
        timestamp = datetime.now().astimezone().isoformat(
            timespec="seconds"
        )
        self.write_execution_log(f"[{timestamp}] {message}")

    def export_report(self):
        """Export assessment results and execution logs as JSON."""
        results_text = self.results.get("1.0", "end-1c").strip()
        log_text = self.execution_log.get("1.0", "end-1c").strip()

        if not results_text and not log_text:
            messagebox.showinfo(
                "Nothing to export",
                "Run an assessment before exporting a report.",
            )
            return

        now = datetime.now().astimezone()
        default_name = (
            "security-assessment-"
            + now.strftime("%Y%m%d-%H%M%S")
            + ".json"
        )

        filepath = filedialog.asksaveasfilename(
            title="Export Assessment Report",
            defaultextension=".json",
            initialfile=default_name,
            filetypes=[("JSON report", "*.json")],
        )

        if not filepath:
            return

        report = {
            "application": "Khatri's Security Assessor",
            "exported_at": now.isoformat(timespec="seconds"),
            "target": self.target.get().strip(),
            "status": self.status.get(),
            "assessment_results": results_text,
            "execution_log": log_text,
        }

        try:
            with open(filepath, "w", encoding="utf-8") as report_file:
                json.dump(
                    report,
                    report_file,
                    indent=2,
                    ensure_ascii=False,
                )
                report_file.write("\n")

            messagebox.showinfo(
                "Export successful",
                f"Report saved to:\n{filepath}",
            )
        except OSError as exc:
            messagebox.showerror(
                "Export failed",
                f"Could not save the report:\n{exc}",
            )

    def export_html_report(self):
        """Export a readable HTML assessment report."""
        import re

        results_text = self.results.get("1.0", "end-1c").strip()
        log_text = self.execution_log.get("1.0", "end-1c").strip()

        if not results_text and not log_text:
            messagebox.showinfo(
                "Nothing to export",
                "Run an assessment before exporting a report.",
            )
            return

        now = datetime.now().astimezone()
        default_name = (
            "security-assessment-"
            + now.strftime("%Y%m%d-%H%M%S")
            + ".html"
        )

        filepath = filedialog.asksaveasfilename(
            title="Export HTML Assessment Report",
            defaultextension=".html",
            initialfile=default_name,
            filetypes=[("HTML report", "*.html")],
        )

        if not filepath:
            return

        target = html.escape(self.target.get().strip() or "Not specified")
        status = html.escape(self.status.get())
        exported_at = html.escape(now.isoformat(timespec="seconds"))

        duration_match = re.search(
            r"(?m)^Duration:\s*(.+)$", results_text
        )
        duration = (
            html.escape(duration_match.group(1))
            if duration_match
            else "Not recorded"
        )

        # Preserve the results while turning detected ports into a table.
        result_lines = results_text.splitlines()
        result_parts = []
        plain_lines = []
        port_rows = []
        in_port_section = False

        port_pattern = re.compile(
            r"^\s*(\d+)\s*/\s*([A-Za-z0-9_-]+)\s+"
            r"[—-]\s+(\S+)(?:\s+(.*))?$"
        )

        def flush_plain_lines():
            if plain_lines:
                escaped = html.escape("\n".join(plain_lines).strip())
                if escaped:
                    result_parts.append(f"<pre>{escaped}</pre>")
                plain_lines.clear()

        def render_port_table(rows):
            rendered_rows = []
            for port, protocol, service, details in rows:
                rendered_rows.append(
                    "<tr>"
                    f"<td>{html.escape(port)}</td>"
                    f"<td>{html.escape(protocol)}</td>"
                    f"<td>{html.escape(service)}</td>"
                    f"<td>{html.escape(details)}</td>"
                    "</tr>"
                )

            if not rendered_rows:
                rendered_rows.append(
                    '<tr><td colspan="4">No open ports recorded.</td></tr>'
                )

            return (
                "<h3>Open TCP Ports</h3>"
                "<div class=\"table-wrap\"><table>"
                "<thead><tr><th>Port</th><th>Protocol</th>"
                "<th>Service</th><th>Product / Version</th></tr></thead>"
                "<tbody>" + "".join(rendered_rows) + "</tbody>"
                "</table></div>"
            )

        for line in result_lines:
            if line.strip() == "Open TCP ports:":
                flush_plain_lines()
                in_port_section = True
                port_rows = []
                continue

            if in_port_section:
                match = port_pattern.match(line)
                if match:
                    port_rows.append(
                        tuple(value or "" for value in match.groups())
                    )
                    continue

                # End the port section at the first non-port line.
                result_parts.append(render_port_table(port_rows))
                in_port_section = False

            plain_lines.append(line)

        if in_port_section:
            result_parts.append(render_port_table(port_rows))

        flush_plain_lines()
        results_html = "\n".join(result_parts) or (
            "<p>No assessment results recorded.</p>"
        )

        log_html = (
            f"<pre>{html.escape(log_text)}</pre>"
            if log_text
            else "<p>No execution log recorded.</p>"
        )

        document = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Khatri's Security Assessor — Report</title>
<style>
:root {{ color-scheme: light; }}
body {{
  font-family: system-ui, sans-serif;
  max-width: 1100px;
  margin: 2rem auto;
  padding: 0 1rem;
  color: #202124;
  line-height: 1.55;
}}
header, section {{
  border: 1px solid #ddd;
  border-radius: 8px;
  padding: 1rem;
  margin-bottom: 1rem;
}}
h1, h2 {{ margin-top: 0; }}
.meta {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: .75rem;
}}
.meta-item {{
  background: #f6f8fa;
  border-radius: 6px;
  padding: .75rem;
  overflow-wrap: anywhere;
}}
.meta-item strong {{ display: block; margin-bottom: .25rem; }}
pre {{
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  background: #f6f8fa;
  padding: 1rem;
  border-radius: 6px;
}}
.table-wrap {{ overflow-x: auto; }}
table {{
  border-collapse: collapse;
  width: 100%;
  margin: .5rem 0 1rem;
}}
th, td {{
  border: 1px solid #d0d7de;
  padding: .65rem;
  text-align: left;
  overflow-wrap: anywhere;
}}
th {{ background: #f6f8fa; }}
footer {{ color: #555; margin-top: 1.5rem; }}
@media print {{
  body {{ max-width: none; margin: 0; }}
  section, header {{ break-inside: avoid; }}
}}
</style>
</head>
<body>
<header>
<h1>Khatri's Security Assessor</h1>
<p>Security assessment report</p>
<div class="meta">
<div class="meta-item"><strong>Target</strong>{target}</div>
<div class="meta-item"><strong>Status</strong>{status}</div>
<div class="meta-item"><strong>Duration</strong>{duration}</div>
<div class="meta-item"><strong>Exported</strong>{exported_at}</div>
</div>
</header>
<section>
<h2>Assessment Results</h2>
{results_html}
</section>
<section>
<h2>Execution Log</h2>
{log_html}
</section>
<footer>
<p>Tool output may be incomplete when a check fails or times out.
Findings require manual review; this report does not certify that a
target is secure.</p>
</footer>
</body>
</html>
"""

        try:
            with open(filepath, "w", encoding="utf-8") as report_file:
                report_file.write(document)

            messagebox.showinfo(
                "Export successful",
                f"HTML report saved to:\n{filepath}",
            )
        except OSError as exc:
            messagebox.showerror(
                "Export failed",
                f"Could not save the HTML report:\n{exc}",
            )


    def clear_results(self):
        """Clear the session report."""
        if self.scanning:
            return

        self.results.configure(state="normal")
        self.results.delete("1.0", "end")
        self.results.configure(state="disabled")
        self.status.set("Report cleared")

    def check_authorization(self):
        if not self.authorized.get():
            messagebox.showwarning(
                "Authorization required",
                "Confirm that you own the target or have explicit permission.",
            )
            return False
        return True

    def validate(self):
        if self.scanning:
            return

        if not self.check_authorization():
            return

        raw_target = self.target.get().strip()
        self.log_activity("Target validation started.")

        try:
            result = validate_target(raw_target)
            details = get_target_details(raw_target)
        except (TargetValidationError, ValueError) as exc:
            self.log_activity(f"Target validation rejected: {exc}")
            self.write_result(
                "TARGET VALIDATION FAILED\n"
                f"Input: {raw_target}\n"
                f"Reason: {exc}"
            )
            self.status.set("Target rejected")
            return
        except Exception as exc:
            self.log_activity(
                f"Target details lookup failed: {type(exc).__name__}: {exc}"
            )
            self.write_result(
                "TARGET DETAILS LOOKUP FAILED\n"
                f"Input: {raw_target}\n"
                f"Details lookup error: {type(exc).__name__}: {exc}"
            )
            self.status.set("Details lookup failed")
            return

        self.write_result(
            "=" * 64 + "\n"
            "TARGET VALIDATION REPORT\n"
            f"Hostname: {result['hostname']}\n"
            f"Type: {result['type']}\n"
            f"Mode: {result['mode']}\n"
            f"Scheme: {result['scheme'] or 'not supplied'}\n"
            f"Port: {result['port'] or 'default / not specified'}\n"
            + "=" * 64 + "\n"
            + details
        )
        self.status.set("Target details appended to report")
        self.log_activity(
            f"Target validation succeeded: type={result['type']}, "
            f"mode={result['mode']}, scheme={result['scheme'] or 'not supplied'}"
        )

    def set_busy(self, busy):
        """Disable scan controls while a scan is running."""
        self.scanning = busy
        state = "disabled" if busy else "normal"

        for button in (
            self.validate_button,
            self.network_button,
            self.web_button,
            self.clear_button,
        ):
            button.configure(state=state)

    def start_network_scan(self):
        if self.scanning or not self.check_authorization():
            return

        try:
            result = validate_target(self.target.get())
        except TargetValidationError as exc:
            self.write_result(f"TARGET REJECTED\n\nReason: {exc}")
            self.status.set("Target rejected")
            return

        if result["mode"] != "network":
            messagebox.showinfo(
                "Enter a hostname or IP",
                "For a TCP scan, enter a bare hostname or IPv4 address.",
            )
            return

        hostname = result["hostname"]

        if not messagebox.askyesno(
            "Confirm network scan",
            f"Scan the top 20 TCP ports on {hostname}?\n\n"
            "Proceed only if you are authorized to assess this host.",
        ):
            return

        self.set_busy(True)
        self.status.set("Network scan running…")
        self.write_result(f"Starting TCP service scan for {hostname}…")
        self.log_activity(
            f"TCP scan started for validated target: {hostname}"
        )

        threading.Thread(
            target=self.network_worker,
            args=(hostname,),
            daemon=True,
        ).start()

    def network_worker(self, hostname):
        try:
            result = scan_tcp_services(
                hostname,
                log_callback=lambda text: self.events.put(
                    ("execution_log", text)
                ),
            )
            self.events.put((
                "activity_log",
                f"TCP scan completed for {result['target_ip']}; "
                f"{len(result['open_ports'])} open TCP port(s) reported."
            ))
            self.events.put(("network_success", result))
        except ScanError as exc:
            self.events.put(("activity_log", f"TCP scan failed: {exc}"))
            self.events.put(("error", str(exc)))
        except Exception as exc:
            message = f"Unexpected error: {type(exc).__name__}: {exc}"
            self.events.put(("activity_log", f"TCP scan failed: {message}"))
            self.events.put(("error", message))

    def start_web_scan(self):
        if self.scanning or not self.check_authorization():
            return

        try:
            result = validate_target(self.target.get())
        except TargetValidationError as exc:
            self.write_result(f"TARGET REJECTED\n\nReason: {exc}")
            self.status.set("Target rejected")
            return

        if result["mode"] != "web":
            messagebox.showinfo(
                "Enter a website URL",
                "Enter a complete HTTP or HTTPS URL, for example "
                "https://your-authorized-test-site.example/",
            )
            return

        target = self.target.get().strip()
        optional = []

        if self.use_nikto.get():
            optional.append("Nikto")
        if self.use_nuclei.get():
            optional.append("Nuclei")
        for enabled, name in (
            (self.use_wafw00f, "WAFW00F"),
            (self.use_httpx, "ProjectDiscovery HTTPX"),
            (self.use_sslscan, "SSLScan"),
            (self.use_dnsrecon, "DNSRecon"),
            (self.use_zap, "OWASP ZAP passive baseline-style"),
        ):
            if enabled.get():
                optional.append(name)

        optional_text = (
            ", ".join(optional) if optional else "no optional active checks"
        )

        if not messagebox.askyesno(
            "Confirm website assessment",
            f"Assess this URL?\n\n{target}\n\n"
            f"Optional checks: {optional_text}\n\n"
            "Only proceed if this target is explicitly authorized. "
            "The checks may send requests to the website.",
        ):
            return

        self.set_busy(True)
        self.status.set("Website assessment running…")
        self.write_result(
            f"Starting website assessment for {target}\n"
            "Tools will run sequentially. Please wait…"
        )

        threading.Thread(
            target=self.web_worker,
            args=(
                target,
                self.use_nikto.get(),
                self.use_nuclei.get(),
                self.use_wafw00f.get(),
                self.use_httpx.get(),
                self.use_sslscan.get(),
                self.use_dnsrecon.get(),
                self.use_zap.get(),
            ),
            daemon=True,
        ).start()

    def web_worker(
        self, target, use_nikto, use_nuclei,
        use_wafw00f, use_httpx, use_sslscan, use_dnsrecon, use_zap,
    ):
        try:
            result = assess_website(
                target,
                include_nikto=use_nikto,
                include_nuclei=use_nuclei,
                include_wafw00f=use_wafw00f,
                include_httpx=use_httpx,
                include_sslscan=use_sslscan,
                include_dnsrecon=use_dnsrecon,
                include_zap=use_zap,
                log_callback=lambda text: self.events.put(
                    ("execution_log", text)
                ),
            )
            self.events.put(("web_success", result))
        except (WebAssessmentError, TargetValidationError, ScanError) as exc:
            self.events.put(("error", str(exc)))
        except Exception as exc:
            self.events.put((
                "error",
                f"Unexpected error: {type(exc).__name__}: {exc}",
            ))


    def process_events(self):
        try:
            while True:
                event, payload = self.events.get_nowait()

                if event == "execution_log":
                    self.write_execution_log(payload)
                    continue
                if event == "activity_log":
                    self.log_activity(payload)
                    continue

                if event == "error":
                    self.set_busy(False)
                    self.status.set("Assessment failed or blocked")
                    self.write_result(
                        "ASSESSMENT FAILED OR BLOCKED\n\n" + payload
                    )
                    continue

                if event == "network_success":
                    self.set_busy(False)
                    lines = [
                        "NETWORK SCAN COMPLETED",
                        "",
                        f"Validated target IP: {payload['target_ip']}",
                        f"Status: {payload.get('status', 'completed').upper()}",
                        f"Started: {payload.get('started_at', 'Not recorded')}",
                        f"Finished: {payload.get('finished_at', 'Not recorded')}",
                        f"Duration: {payload.get('duration_seconds', 'Not recorded')} seconds",
                        "",
                        "Open TCP ports:",
                    ]

                    ports = payload["open_ports"]
                    if not ports:
                        lines.append("No open ports were reported.")
                    else:
                        for item in ports:
                            detail = " ".join(
                                part for part in (
                                    item["product"], item["version"]
                                ) if part
                            )
                            lines.append(
                                f"{item['port']}/{item['protocol']} — "
                                f"{item['service']} {detail}".rstrip()
                            )

                    lines.append(
                        "\nThis is a limited port scan, not a complete "
                        "vulnerability assessment."
                    )
                    self.write_result("\n".join(lines))
                    self.status.set("Network scan completed")
                    continue

                if event == "web_success":
                    self.set_busy(False)
                    lines = [
                        "WEBSITE ASSESSMENT RESULTS",
                        "",
                        f"Target: {payload['target']}",
                        f"Hostname: {payload['hostname']}",
                        "",
                        "Tool results:",
                    ]

                    for item in payload["results"]:
                        lines.extend([
                            "",
                            "=" * 60,
                            f"Tool: {item['tool']}",
                            f"Status: {item['status']}",
                            "=" * 60,
                            item.get("output", "(No output)"),
                        ])

                    lines.extend([
                        "",
                        "IMPORTANT:",
                        "A completed tool run does not mean the site is "
                        "secure. Findings require review, and tool errors "
                        "or timeouts mean that checks may be incomplete.",
                    ])
                    self.write_result("\n".join(lines))
                    self.status.set("Website assessment finished")
        except queue.Empty:
            pass

        self.root.after(100, self.process_events)


def main():
    root = tk.Tk()
    SecurityAssessor(root)
    root.mainloop()


if __name__ == "__main__":
    main()
