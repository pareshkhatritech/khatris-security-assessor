# Khatri's Security Assessor

**Version:** 1.0.0  
**Platform:** Kali Linux  
**Interface:** Python, PySide6 (Qt)  
**Browser:** Embedded Chromium

## Overview

Khatri's Security Assessor is a desktop-based security assessment application designed to organize web application and infrastructure security testing through a structured 12-task workflow.

It combines browser interaction recording, security assessment tools, manual result recording and report generation in one desktop interface.

## Key Features

- Qt-based desktop interface.
- Embedded Chromium browser.
- Browser interaction recording.
- Twelve numbered assessment tasks.
- Independent task execution.
- Sequential full-plan execution.
- Manual assessment result recording.
- JSON and HTML report export.
- Existing scanner modules retained.

## Assessment Workflow

1. Target and authorization validation.
2. Browser functional smoke test and action recorder.
3. Website technology discovery.
4. Network service scan.
5. TLS/HTTPS assessment.
6. DNS configuration assessment.
7. Web security workflow.
8. Authentication and authorization.
9. Source and dependency checks.
10. Single-request performance baseline.
11. Accessibility and browser audit.
12. Deployment readiness.

## Requirements

- Kali Linux or compatible Linux distribution.
- Supported Python version.
- Existing project virtual environment.
- PySide6 desktop dependencies.
- Security utilities required by individual assessment tasks.

Optional browser testing requires Playwright and its installed browser engines.

## Installation

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd security-assessor

python3 -m venv .venv
source .venv/bin/activate

python -m pip install -r requirements.txt
python -m pip install -r requirements-desktop.txt
```

If the project uses an existing virtual environment, follow its documented setup instead.

## Launch

```bash
./run_assessor.sh
```

Alternatively:

```bash
python desktop_app.py
```

## Optional Browser Testing

```bash
python -m pip install -r requirements-browser.txt
python -m playwright install chromium firefox webkit
```

## Assessment Status

- PASS: Defined check completed and met its criteria.
- FAIL: A defined criterion was not met.
- PARTIAL: Some checks completed.
- SKIPPED: Intentionally not executed.
- BLOCKED: Required prerequisite unavailable.
- ERROR: Execution failed.
- TIMEOUT: Tool exceeded its time limit.
- NOT RUN: Task has not started.
- RUNNING: Task is executing.

## Reporting

The application supports JSON and HTML report export.

Review scanner output and supporting evidence before interpreting a result. A successful tool exit code alone does not establish security.

## Security and Authorization

Only assess systems you own or have explicit authorization to test.

Some assessment modules send active requests to target systems. Use approved testing scopes and preferably a staging environment.

## Limitations

- Network scanning is limited to the top 20 TCP ports and public IPv4 scope.
- Browser smoke checks do not establish complete WCAG conformance.
- Performance baseline is a single-request check, not a load test.
- Database integrity, backup restoration and complete authenticated role testing require additional implementation or operator evidence.
- Optional cross-browser testing requires Playwright browser engines.

## Project Structure

See the repository directories and source files for the actual implementation.

## License

Add the appropriate license after deciding how the project will be distributed.

## Author

Paresh Khatri

**Project:** Khatri's Security Assessor
