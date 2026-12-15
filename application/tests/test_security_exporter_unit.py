import json
import sys
import tempfile
import unittest
from pathlib import Path

EXP_DIR = Path(__file__).resolve().parents[2] / "monitoring" / "exporters" / "security_exporter"
if str(EXP_DIR) not in sys.path:
    sys.path.insert(0, str(EXP_DIR))

from exporter import build_prometheus_text


class SecurityExporterUnitTests(unittest.TestCase):
    def test_reports_zero_executed_when_no_scan_report_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            text = build_prometheus_text(Path(tmp))
            self.assertIn("security_scan_executed 0", text)
            self.assertIn('security_gate_decision{decision="NONE"} 1', text)

    def test_corrupt_report_returns_safe_zero_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp)
            (reports / "normalized-findings.json").write_text("{truncated", encoding="utf-8")
            text = build_prometheus_text(reports)
            self.assertIn("security_scan_executed 0", text)
            self.assertIn("security_gate_blocked 0", text)
            self.assertIn('security_gate_decision{decision="NONE"} 1', text)

    def test_renders_real_findings_and_history_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp)
            (reports / "normalized-findings.json").write_text(
                json.dumps(
                    {
                        "scan_timestamp": "2026-12-09T12:00:00+00:00",
                        "decision": "BLOCK",
                        "exempted_findings": 1,
                        "counts_by_severity": {
                            "CRITICAL": 1,
                            "HIGH": 0,
                            "MEDIUM": 2,
                            "LOW": 0,
                            "INFO": 0,
                        },
                        "findings": [
                            {"tool": "gitleaks", "severity": "CRITICAL", "exempted": False},
                            {"tool": "owasp-zap", "severity": "MEDIUM", "exempted": False},
                            {"tool": "owasp-zap", "severity": "MEDIUM", "exempted": False},
                            {"tool": "owasp-zap", "severity": "HIGH", "exempted": True},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (reports / "history.jsonl").write_text(
                json.dumps({"decision": "ALLOW"}) + "\n" + json.dumps({"decision": "BLOCK"}) + "\n",
                encoding="utf-8",
            )
            text = build_prometheus_text(reports)
            self.assertIn("security_scan_executed 1", text)
            self.assertIn("security_gate_blocked 1", text)
            self.assertIn('security_gate_decision{decision="BLOCK"} 1', text)
            self.assertIn('security_findings_total{tool="gitleaks",severity="CRITICAL"} 1', text)
            self.assertIn('security_findings_total{tool="owasp-zap",severity="MEDIUM"} 2', text)
            self.assertIn("security_findings_exempted_total 1", text)
            self.assertIn('security_pipeline_runs_total{decision="BLOCK"} 1', text)


if __name__ == "__main__":
    unittest.main()
