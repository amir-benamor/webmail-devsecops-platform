#!/usr/bin/env python3
"""Static validation of repository configuration assets for CI.

Checks that structured observability/performance assets parse cleanly, that
Grafana dashboards carry the expected identity fields, and that workflow files
are syntactically valid YAML.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DASHBOARD_DIR = ROOT / "monitoring" / "grafana" / "dashboards"
YAML_FILES = [
    ROOT / "docker-compose.yml",
    ROOT / "monitoring" / "prometheus" / "prometheus.yml",
    ROOT / "monitoring" / "prometheus" / "alert-rules.yml",
    ROOT / "monitoring" / "alertmanager" / "alertmanager.yml",
    ROOT / "monitoring" / "grafana" / "provisioning" / "datasources" / "datasources.yml",
    ROOT / "monitoring" / "grafana" / "provisioning" / "dashboards" / "dashboards.yml",
    ROOT / "monitoring" / "grafana" / "provisioning" / "alerting" / "alerting.yml",
    ROOT / "monitoring" / "loki" / "loki-config.yml",
    ROOT / "monitoring" / "promtail" / "promtail-config.yml",
    ROOT / "monitoring" / "tempo" / "tempo-config.yml",
    ROOT / "monitoring" / "opentelemetry" / "otel-collector-config.yml",
    ROOT / "security" / "policies" / "policy.yml",
    ROOT / "security" / "policies" / "exceptions.yml",
]
JSON_FILES = [ROOT / "performance" / "k6" / "profiles.json"]
WORKFLOW_DIR = ROOT / ".github" / "workflows"


def main() -> int:
    errors: list[str] = []
    checked = 0

    for path in YAML_FILES + sorted(WORKFLOW_DIR.glob("*.yml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not data:
                errors.append(f"{path.relative_to(ROOT)}: expected a non-empty mapping")
            checked += 1
        except (OSError, yaml.YAMLError) as exc:
            errors.append(f"{path.relative_to(ROOT)}: invalid YAML ({exc})")

    for path in JSON_FILES:
        try:
            json.loads(path.read_text(encoding="utf-8"))
            checked += 1
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{path.relative_to(ROOT)}: invalid JSON ({exc})")

    seen_uids: set[str] = set()
    dashboards = sorted(DASHBOARD_DIR.glob("*.json"))
    if len(dashboards) != 5:
        errors.append(f"Expected 5 Grafana dashboards, found {len(dashboards)}")
    for path in dashboards:
        try:
            dashboard = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{path.relative_to(ROOT)}: invalid JSON ({exc})")
            continue
        checked += 1
        for field in ("title", "uid", "panels"):
            if not dashboard.get(field):
                errors.append(f"{path.relative_to(ROOT)}: missing '{field}'")
        uid = str(dashboard.get("uid", ""))
        if uid in seen_uids:
            errors.append(f"{path.relative_to(ROOT)}: duplicate dashboard uid '{uid}'")
        seen_uids.add(uid)

    policy_path = ROOT / "security" / "policies" / "policy.yml"
    try:
        policy = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
        actions = policy.get("severity_actions", {}) if isinstance(policy, dict) else {}
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            if severity not in actions:
                errors.append(f"policy.yml: missing severity action for {severity}")
        if "missing_report_policy" not in policy:
            errors.append("policy.yml: missing missing_report_policy (fail-closed setting)")
    except (OSError, yaml.YAMLError) as exc:
        errors.append(f"policy.yml: {exc}")

    if errors:
        print("Repository validation failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    print(f"Repository validation passed ({checked} structured files checked).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
