#!/usr/bin/env python3
"""Prometheus exporter exposing real DevSecOps scan reports and policy gate metrics."""

from __future__ import annotations

import json
import os
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
TOOLS = ("semgrep", "trivy-sca", "trivy-image", "gitleaks", "owasp-zap")
DECISIONS = ("ALLOW", "ALLOW_WITH_WARNINGS", "BLOCK", "APPROVAL_REQUIRED", "NONE")


def _parse_iso_epoch(ts: str) -> float:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def build_prometheus_text(reports_dir: Path) -> str:
    """Render Prometheus exposition text strictly from real generated report files."""
    findings_file = reports_dir / "normalized-findings.json"
    history_file = reports_dir / "history.jsonl"

    lines: list[str] = [
        "# HELP security_scan_executed Whether at least one real security report exists (1=yes, 0=no)",
        "# TYPE security_scan_executed gauge",
    ]

    if not findings_file.exists():
        lines.extend(
            [
                "security_scan_executed 0",
                "# HELP security_gate_blocked Whether latest security gate blocked deployment (1=blocked, 0=allowed)",
                "# TYPE security_gate_blocked gauge",
                "security_gate_blocked 0",
                "# HELP security_last_scan_timestamp_seconds Unix timestamp of latest security evaluation",
                "# TYPE security_last_scan_timestamp_seconds gauge",
                "security_last_scan_timestamp_seconds 0",
                "# HELP security_gate_decision One-hot indicator of latest security gate decision",
                "# TYPE security_gate_decision gauge",
            ]
        )
        for dec in DECISIONS:
            val = 1 if dec == "NONE" else 0
            lines.append(f'security_gate_decision{{decision="{dec}"}} {val}')
        return "\n".join(lines) + "\n"

    try:
        report: dict[str, Any] = json.loads(findings_file.read_text(encoding="utf-8"))
        if not isinstance(report, dict):
            raise ValueError("report root must be a JSON object")
    except (OSError, ValueError):
        # Report is partially written or corrupt: expose a safe zero state and
        # let the next scrape pick up the complete artifact.
        lines.extend(
            [
                "security_scan_executed 0",
                "security_gate_blocked 0",
                "security_last_scan_timestamp_seconds 0",
                'security_gate_decision{decision="NONE"} 1',
            ]
        )
        return "\n".join(lines) + "\n"
    decision = str(report.get("decision", "NONE"))
    blocked = 1 if decision in ("BLOCK", "APPROVAL_REQUIRED") else 0
    scan_epoch = _parse_iso_epoch(str(report.get("scan_timestamp", "")))
    counts_by_sev = report.get("counts_by_severity", {})
    exempted = int(report.get("exempted_findings", 0))

    tool_sev_counts: dict[tuple[str, str], int] = {
        (tool, sev): 0 for tool in TOOLS for sev in SEVERITIES
    }
    for finding in report.get("findings", []):
        if finding.get("exempted"):
            continue
        key = (str(finding.get("tool", "unknown")), str(finding.get("severity", "INFO")))
        tool_sev_counts[key] = tool_sev_counts.get(key, 0) + 1

    history_counts: dict[str, int] = {d: 0 for d in DECISIONS if d != "NONE"}
    if history_file.exists():
        for raw_line in history_file.read_text(encoding="utf-8").splitlines():
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            try:
                entry = json.loads(raw_line)
                dec = str(entry.get("decision", ""))
                if dec:
                    history_counts[dec] = history_counts.get(dec, 0) + 1
            except json.JSONDecodeError:
                continue

    lines.extend(
        [
            "security_scan_executed 1",
            "# HELP security_gate_blocked Whether latest security gate blocked deployment (1=blocked, 0=allowed)",
            "# TYPE security_gate_blocked gauge",
            f"security_gate_blocked {blocked}",
            "# HELP security_last_scan_timestamp_seconds Unix timestamp of latest security evaluation",
            "# TYPE security_last_scan_timestamp_seconds gauge",
            f"security_last_scan_timestamp_seconds {scan_epoch:.0f}",
            "# HELP security_findings_exempted_total Active exempted findings under policy exceptions",
            "# TYPE security_findings_exempted_total gauge",
            f"security_findings_exempted_total {exempted}",
            "# HELP security_gate_decision One-hot indicator of latest security gate decision",
            "# TYPE security_gate_decision gauge",
        ]
    )
    for dec in DECISIONS:
        val = 1 if dec == decision else 0
        lines.append(f'security_gate_decision{{decision="{dec}"}} {val}')

    lines.extend(
        [
            "# HELP security_findings_by_severity Active findings grouped by severity",
            "# TYPE security_findings_by_severity gauge",
        ]
    )
    for sev in SEVERITIES:
        lines.append(
            f'security_findings_by_severity{{severity="{sev}"}} {int(counts_by_sev.get(sev, 0))}'
        )

    lines.extend(
        [
            "# HELP security_findings_total Active findings grouped by tool and severity",
            "# TYPE security_findings_total gauge",
        ]
    )
    for (tool, sev), count in sorted(tool_sev_counts.items()):
        lines.append(f'security_findings_total{{tool="{tool}",severity="{sev}"}} {count}')

    lines.extend(
        [
            "# HELP security_pipeline_runs_total Recorded security gate evaluations by decision",
            "# TYPE security_pipeline_runs_total counter",
        ]
    )
    for dec, count in sorted(history_counts.items()):
        lines.append(f'security_pipeline_runs_total{{decision="{dec}"}} {count}')

    return "\n".join(lines) + "\n"


class SecurityMetricsHandler(BaseHTTPRequestHandler):
    reports_dir = Path(os.getenv("SECURITY_REPORTS_DIR", "/security/reports"))

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            payload = b'{"status":"ok"}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if self.path == "/metrics":
            payload = build_prometheus_text(self.reports_dir).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return None


def main() -> None:
    port = int(os.getenv("SECURITY_EXPORTER_PORT", "9115"))
    server = HTTPServer(("0.0.0.0", port), SecurityMetricsHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
