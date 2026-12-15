#!/usr/bin/env python3
"""Centralized security finding normalizer and configurable policy gate."""

from __future__ import annotations

import argparse
import fnmatch
import html
import json
import os
import sys
from collections.abc import Callable
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEMGREP_SEVERITY_MAP = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
}
ZAP_RISK_MAP = {
    "3": "HIGH",
    "2": "MEDIUM",
    "1": "LOW",
    "0": "INFO",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
}


def _strip_yaml_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    return value


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse structured YAML configs without external dependencies."""
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    except ImportError:
        pass

    root: dict[str, Any] = {}
    current_section: str | None = None
    current_list_item: dict[str, Any] | None = None

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if indent == 0 and stripped.endswith(":"):
            current_section = stripped[:-1].strip()
            root[current_section] = [] if current_section == "exceptions" else {}
            current_list_item = None
            continue

        if indent == 0 and ":" in stripped:
            k, v = stripped.split(":", 1)
            root[k.strip()] = _strip_yaml_quotes(v)
            current_section = None
            current_list_item = None
            continue

        if current_section is None:
            continue

        if stripped.startswith("- "):
            item_body = stripped[2:].strip()
            if not isinstance(root[current_section], list):
                root[current_section] = []
            current_list_item = {}
            root[current_section].append(current_list_item)
            if ":" in item_body:
                k, v = item_body.split(":", 1)
                current_list_item[k.strip()] = _strip_yaml_quotes(v)
            continue

        if ":" in stripped:
            k, v = stripped.split(":", 1)
            key = k.strip()
            val_raw = _strip_yaml_quotes(v)
            val: Any = val_raw
            if val_raw.lower() == "true":
                val = True
            elif val_raw.lower() == "false":
                val = False
            elif val_raw.isdigit():
                val = int(val_raw)

            if current_list_item is not None and indent >= 4:
                current_list_item[key] = val
            elif isinstance(root[current_section], dict):
                root[current_section][key] = val

    return root


def load_yaml_file(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return _parse_simple_yaml(path.read_text(encoding="utf-8"))


def normalize_severity(raw: str) -> str:
    upper = (raw or "INFO").strip().upper()
    if upper in SEVERITIES:
        return upper
    return SEMGREP_SEVERITY_MAP.get(upper, "INFO")


def parse_semgrep(path: Path, timestamp: str) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    findings: list[dict[str, Any]] = []
    for item in data.get("results", []):
        extra = item.get("extra", {})
        meta = extra.get("metadata", {})
        raw_sev = str(meta.get("severity") or extra.get("severity") or "MEDIUM")
        sev = SEMGREP_SEVERITY_MAP.get(raw_sev.upper(), normalize_severity(raw_sev))
        findings.append(
            {
                "id": str(item.get("check_id", "semgrep-rule")),
                "tool": "semgrep",
                "component": f"{item.get('path', 'unknown')}:{item.get('start', {}).get('line', 0)}",
                "severity": sev,
                "description": str(extra.get("message", "Semgrep SAST finding")),
                "remediation": str(
                    meta.get(
                        "remediation",
                        "Review code against OWASP secure coding guidelines and fix the flagged pattern.",
                    )
                ),
                "scan_timestamp": timestamp,
            }
        )
    return findings


def parse_trivy(path: Path, tool_label: str, timestamp: str) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    findings: list[dict[str, Any]] = []
    for result in data.get("Results", []):
        target = str(result.get("Target", "unknown"))
        for vuln in result.get("Vulnerabilities") or []:
            pkg = vuln.get("PkgName", "unknown")
            installed = vuln.get("InstalledVersion", "")
            fixed = vuln.get("FixedVersion", "")
            remediation = (
                f"Upgrade {pkg} from {installed} to {fixed}."
                if fixed
                else f"No upstream fix version reported yet for {pkg} ({installed}); apply vendor mitigation."
            )
            findings.append(
                {
                    "id": str(vuln.get("VulnerabilityID", "TRIVY-VULN")),
                    "tool": tool_label,
                    "component": f"{target} ({pkg}@{installed})",
                    "severity": normalize_severity(str(vuln.get("Severity", "LOW"))),
                    "description": str(
                        vuln.get("Title")
                        or vuln.get("Description")
                        or "Dependency/container vulnerability"
                    ),
                    "remediation": remediation,
                    "scan_timestamp": timestamp,
                }
            )
    return findings


def parse_gitleaks(path: Path, timestamp: str, secret_severity: str) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    raw_text = path.read_text(encoding="utf-8").strip()
    if not raw_text:
        return []
    data = json.loads(raw_text)
    if not isinstance(data, list):
        return []
    findings: list[dict[str, Any]] = []
    for item in data:
        rule_id = str(item.get("RuleID", "gitleaks-secret"))
        file_path = str(item.get("File", "unknown"))
        line = item.get("StartLine", 0)
        # Never copy Match or Secret values into reports.
        findings.append(
            {
                "id": rule_id,
                "tool": "gitleaks",
                "component": f"{file_path}:{line}",
                "severity": normalize_severity(secret_severity),
                "description": str(
                    item.get("Description", "Potential hardcoded secret detected (value redacted)")
                ),
                "remediation": "Remove the secret from source history, rotate the credential immediately, and inject via environment variables.",
                "scan_timestamp": timestamp,
            }
        )
    return findings


def parse_zap(path: Path, timestamp: str) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    findings: list[dict[str, Any]] = []
    for site in data.get("site", []):
        site_name = site.get("@name", "webmail")
        for alert in site.get("alerts", []):
            risk_code = str(alert.get("riskcode", "1")).lower()
            sev = ZAP_RISK_MAP.get(risk_code, "LOW")
            instances = alert.get("instances") or []
            uri = instances[0].get("uri", site_name) if instances else site_name
            findings.append(
                {
                    "id": f"ZAP-{alert.get('pluginid', '0')}",
                    "tool": "owasp-zap",
                    "component": str(uri),
                    "severity": sev,
                    "description": str(alert.get("name") or alert.get("alert") or "DAST finding"),
                    "remediation": str(
                        alert.get("solution") or "Harden HTTP endpoint configuration and headers."
                    )
                    .replace("<p>", "")
                    .replace("</p>", " ")
                    .strip(),
                    "scan_timestamp": timestamp,
                }
            )
    return findings


TOOL_ORDER = ("semgrep", "trivy-sca", "trivy-image", "gitleaks", "owasp-zap")


def collect_findings(
    report_paths: dict[str, Path | None],
    required_tools: set[str],
    timestamp: str,
    secret_severity: str = "CRITICAL",
    missing_severity: str = "CRITICAL",
) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse available scanner reports and fail closed on missing required ones.

    Returns ``(findings, tools_executed)``. A required report that is absent,
    unreadable, or contains invalid JSON produces a blocking ``policy-gate``
    finding instead of being silently skipped.
    """
    parsers: dict[str, Callable[[Path], list[dict[str, Any]]]] = {
        "semgrep": lambda p: parse_semgrep(p, timestamp),
        "trivy-sca": lambda p: parse_trivy(p, "trivy-sca", timestamp),
        "trivy-image": lambda p: parse_trivy(p, "trivy-image", timestamp),
        "gitleaks": lambda p: parse_gitleaks(p, timestamp, secret_severity),
        "owasp-zap": lambda p: parse_zap(p, timestamp),
    }
    unknown_required = sorted(required_tools - set(parsers))
    if unknown_required:
        raise ValueError(f"Unknown tool(s) in required list: {', '.join(unknown_required)}")

    findings: list[dict[str, Any]] = []
    tools_executed: list[str] = []

    for tool in TOOL_ORDER:
        path = report_paths.get(tool)
        reason: str | None = None
        if path is None:
            reason = "report argument not provided"
        elif not path.exists():
            reason = "report file not found"
        else:
            try:
                findings.extend(parsers[tool](path))
                tools_executed.append(tool)
                continue
            except (json.JSONDecodeError, OSError, TypeError, ValueError) as exc:
                reason = f"unreadable or invalid report ({type(exc).__name__})"
        if tool not in required_tools:
            continue
        component = str(path) if path is not None else "<not provided>"
        findings.append(
            {
                "id": f"PIPELINE-REPORT-MISSING-{tool.upper()}",
                "tool": "policy-gate",
                "component": f"{tool} ({component})",
                "severity": normalize_severity(missing_severity),
                "description": (
                    f"Required scanner report for {tool} is missing or invalid: {reason}. "
                    "Failing closed so a broken scanner cannot silently weaken the gate."
                ),
                "remediation": (
                    "Inspect the scanner step logs, resolve the tooling error, and re-run the "
                    "pipeline before allowing deployment."
                ),
                "scan_timestamp": timestamp,
            }
        )

    return findings, tools_executed


def match_exception(
    finding: dict[str, Any], exceptions: list[dict[str, Any]], today: date
) -> dict[str, Any] | None:
    for exc in exceptions:
        if str(exc.get("id", "")) != finding["id"]:
            continue
        exc_tool = str(exc.get("tool", ""))
        if exc_tool and exc_tool != finding["tool"]:
            continue
        comp_pattern = str(exc.get("component", "*"))
        if comp_pattern and comp_pattern != "*":
            comp = finding["component"]
            if comp_pattern not in comp and not fnmatch.fnmatch(comp, comp_pattern):
                continue
        justification = str(exc.get("justification", "")).strip()
        reviewer = str(exc.get("reviewer", "")).strip()
        exp_str = str(exc.get("expiration_date", "")).strip()
        if not justification or not reviewer or not exp_str:
            continue
        try:
            exp_date = date.fromisoformat(exp_str)
        except ValueError:
            continue
        if exp_date < today:
            continue
        return {
            "justification": justification,
            "expiration_date": exp_str,
            "reviewer": reviewer,
        }
    return None


def evaluate(
    findings: list[dict[str, Any]],
    policy: dict[str, Any],
    exceptions_cfg: dict[str, Any],
    approve_required: bool = False,
    pipeline_run_id: str = "local",
    tools_executed: list[str] | None = None,
) -> dict[str, Any]:
    now_iso = datetime.now(UTC).isoformat()
    today = datetime.now(UTC).date()

    severity_actions = policy.get("severity_actions", {})
    if not severity_actions:
        severity_actions = {
            "CRITICAL": "block",
            "HIGH": "block",
            "MEDIUM": "warn",
            "LOW": "allow",
            "INFO": "allow",
        }
    thresholds = policy.get("thresholds", {})
    max_medium = int(thresholds.get("max_medium_before_block", 25))
    exceptions = exceptions_cfg.get("exceptions", [])
    if not isinstance(exceptions, list):
        exceptions = []

    counts_by_severity = dict.fromkeys(SEVERITIES, 0)
    counts_by_tool: dict[str, int] = {}
    blocked_count = 0
    approval_needed_count = 0
    warning_count = 0
    exempted_count = 0

    evaluated_findings: list[dict[str, Any]] = []
    for raw_finding in findings:
        finding = dict(raw_finding)
        tool = finding["tool"]
        sev = normalize_severity(finding["severity"])
        finding["severity"] = sev
        counts_by_tool[tool] = counts_by_tool.get(tool, 0) + 1

        exc = match_exception(finding, exceptions, today)
        if exc:
            finding["exempted"] = True
            finding["exception"] = exc
            finding["pipeline_status"] = "EXEMPTED"
            exempted_count += 1
            evaluated_findings.append(finding)
            continue

        finding["exempted"] = False
        counts_by_severity[sev] = counts_by_severity.get(sev, 0) + 1
        action = str(severity_actions.get(sev, policy.get("default_action", "allow"))).lower()

        if action == "block":
            finding["pipeline_status"] = "BLOCKED"
            blocked_count += 1
        elif action == "require_approval":
            if approve_required:
                finding["pipeline_status"] = "APPROVED_WITH_WARNINGS"
                warning_count += 1
            else:
                finding["pipeline_status"] = "APPROVAL_REQUIRED"
                approval_needed_count += 1
        elif action == "warn":
            finding["pipeline_status"] = "WARNING"
            warning_count += 1
        else:
            finding["pipeline_status"] = "ALLOWED"

        evaluated_findings.append(finding)

    if counts_by_severity["MEDIUM"] > max_medium:
        blocked_count += 1

    if blocked_count > 0:
        decision = "BLOCK"
        exit_code = 2
    elif approval_needed_count > 0:
        decision = "APPROVAL_REQUIRED"
        exit_code = 2
    elif warning_count > 0:
        decision = "ALLOW_WITH_WARNINGS"
        exit_code = 0
    else:
        decision = "ALLOW"
        exit_code = 0

    return {
        "schema_version": "1.0",
        "scan_timestamp": now_iso,
        "pipeline_run_id": pipeline_run_id,
        "tools_executed": tools_executed or sorted(counts_by_tool.keys()),
        "decision": decision,
        "exit_code": exit_code,
        "total_findings": len(evaluated_findings),
        "active_findings": len(evaluated_findings) - exempted_count,
        "exempted_findings": exempted_count,
        "blocked_findings": blocked_count,
        "warning_findings": warning_count,
        "counts_by_severity": counts_by_severity,
        "counts_by_tool": counts_by_tool,
        "findings": evaluated_findings,
    }


def render_markdown_summary(report: dict[str, Any]) -> str:
    lines = [
        "# Security Policy Gate Report",
        "",
        f"- **Decision:** `{report['decision']}`",
        f"- **Timestamp (UTC):** `{report['scan_timestamp']}`",
        f"- **Pipeline Run:** `{report['pipeline_run_id']}`",
        f"- **Tools Executed:** {', '.join(report['tools_executed']) or 'none'}",
        f"- **Total Findings:** {report['total_findings']} (Active: {report['active_findings']}, Exempted: {report['exempted_findings']})",
        "",
        "## Severity Breakdown (Active Findings)",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
    ]
    for sev in SEVERITIES:
        lines.append(f"| {sev} | {report['counts_by_severity'].get(sev, 0)} |")

    lines.extend(["", "## Findings Detail", ""])
    if not report["findings"]:
        lines.append("No vulnerabilities or secrets detected.")
    else:
        lines.append("| Tool | Severity | ID | Component | Status | Description |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in report["findings"][:100]:
            desc = f["description"].replace("|", "/").replace("\n", " ")[:120]
            comp = f["component"].replace("|", "/")
            lines.append(
                f"| {f['tool']} | {f['severity']} | `{f['id']}` | `{comp}` | `{f['pipeline_status']}` | {desc} |"
            )
    return "\n".join(lines) + "\n"


def render_html_summary(report: dict[str, Any]) -> str:
    rows = []
    for f in report["findings"][:200]:
        rows.append(
            "<tr>"
            f"<td>{html.escape(f['tool'])}</td>"
            f"<td>{html.escape(f['severity'])}</td>"
            f"<td><code>{html.escape(f['id'])}</code></td>"
            f"<td><code>{html.escape(f['component'])}</code></td>"
            f"<td>{html.escape(f['pipeline_status'])}</td>"
            f"<td>{html.escape(f['description'])}</td>"
            f"<td>{html.escape(f['remediation'])}</td>"
            "</tr>"
        )
    table_body = "\n".join(rows) or '<tr><td colspan="7">No findings reported.</td></tr>'
    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Security Policy Gate Report</title>"
        "<style>body{font-family:sans-serif;margin:2rem;}table{border-collapse:collapse;width:100%;}"
        "th,td{border:1px solid #d0d7de;padding:8px;text-align:left;font-size:13px;}th{background:#f6f8fa;}"
        ".badge{padding:4px 8px;border-radius:4px;background:#0f172a;color:#fff;}</style></head><body>"
        f"<h1>Security Policy Gate Report <span class='badge'>{html.escape(report['decision'])}</span></h1>"
        f"<p>Timestamp: {html.escape(report['scan_timestamp'])} | Run: {html.escape(report['pipeline_run_id'])}</p>"
        "<table><thead><tr><th>Tool</th><th>Severity</th><th>ID</th><th>Component</th>"
        "<th>Status</th><th>Description</th><th>Remediation</th></tr></thead>"
        f"<tbody>{table_body}</tbody></table></body></html>"
    )


def main() -> int:
    # Windows consoles often default to cp1252, while scanner descriptions may
    # contain Unicode punctuation. Never fail the gate because of console I/O.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        description="Evaluate DevSecOps security scan reports against policy."
    )
    parser.add_argument("--semgrep", type=Path)
    parser.add_argument("--trivy-sca", type=Path)
    parser.add_argument("--trivy-image", type=Path)
    parser.add_argument("--gitleaks", type=Path)
    parser.add_argument("--zap", type=Path)
    parser.add_argument("--policy", type=Path, default=Path("security/policies/policy.yml"))
    parser.add_argument("--exceptions", type=Path, default=Path("security/policies/exceptions.yml"))
    parser.add_argument("--output-dir", type=Path, default=Path("security/reports"))
    parser.add_argument("--pipeline-run-id", default=os.getenv("GITHUB_RUN_ID", "local"))
    parser.add_argument(
        "--require-tools",
        default="",
        help=(
            "Comma-separated scanner tools whose reports are mandatory "
            f"({', '.join(TOOL_ORDER)}). Missing or invalid reports fail closed."
        ),
    )
    parser.add_argument(
        "--approve-required",
        action="store_true",
        default=os.getenv("SECURITY_MANUAL_APPROVAL", "false").lower() == "true",
    )
    args = parser.parse_args()

    if not args.policy.exists():
        print(f"Policy file not found: {args.policy}", file=sys.stderr)
        return 3

    now_iso = datetime.now(UTC).isoformat()
    policy = load_yaml_file(args.policy)
    exceptions_cfg = load_yaml_file(args.exceptions)
    secret_sev = str(policy.get("secrets_policy", {}).get("treat_as_severity", "CRITICAL"))
    missing_sev = str(policy.get("missing_report_policy", {}).get("treat_as_severity", "CRITICAL"))
    required_tools = {t.strip() for t in args.require_tools.split(",") if t.strip()}
    report_paths: dict[str, Path | None] = {
        "semgrep": args.semgrep,
        "trivy-sca": args.trivy_sca,
        "trivy-image": args.trivy_image,
        "gitleaks": args.gitleaks,
        "owasp-zap": args.zap,
    }
    try:
        findings, tools_executed = collect_findings(
            report_paths=report_paths,
            required_tools=required_tools,
            timestamp=now_iso,
            secret_severity=secret_sev,
            missing_severity=missing_sev,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 3

    report = evaluate(
        findings=findings,
        policy=policy,
        exceptions_cfg=exceptions_cfg,
        approve_required=args.approve_required,
        pipeline_run_id=args.pipeline_run_id,
        tools_executed=tools_executed,
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "normalized-findings.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    with (args.output_dir / "history.jsonl").open("a", encoding="utf-8") as hist:
        hist.write(
            json.dumps(
                {
                    "scan_timestamp": report["scan_timestamp"],
                    "pipeline_run_id": report["pipeline_run_id"],
                    "decision": report["decision"],
                    "tools_executed": report["tools_executed"],
                    "counts_by_severity": report["counts_by_severity"],
                    "counts_by_tool": report["counts_by_tool"],
                    "total_findings": report["total_findings"],
                }
            )
            + "\n"
        )

    md_summary = render_markdown_summary(report)
    (args.output_dir / "gate-summary.md").write_text(md_summary, encoding="utf-8")
    (args.output_dir / "gate-summary.html").write_text(
        render_html_summary(report), encoding="utf-8"
    )

    print(md_summary)
    return int(report["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
