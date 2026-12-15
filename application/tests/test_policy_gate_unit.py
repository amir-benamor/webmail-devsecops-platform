import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_SEC_DIR = Path(__file__).resolve().parents[2] / "scripts" / "security"
if str(SCRIPTS_SEC_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_SEC_DIR))

from evaluate_policy import (
    collect_findings,
    evaluate,
    parse_gitleaks,
    parse_semgrep,
    parse_trivy,
    parse_zap,
)


class PolicyGateUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = {
            "default_action": "allow",
            "severity_actions": {
                "CRITICAL": "block",
                "HIGH": "block",
                "MEDIUM": "warn",
                "LOW": "allow",
                "INFO": "allow",
            },
            "thresholds": {"max_medium_before_block": 25},
        }

    def test_blocks_on_critical_and_high_and_allows_medium_warnings(self) -> None:
        findings = [
            {
                "id": "CVE-2025-9999",
                "tool": "trivy-sca",
                "component": "requirements.txt (demo@1.0.0)",
                "severity": "HIGH",
                "description": "Test high vulnerability",
                "remediation": "Upgrade demo",
                "scan_timestamp": "2026-12-09T00:00:00Z",
            }
        ]
        report = evaluate(findings, self.policy, {"exceptions": []})
        self.assertEqual(report["decision"], "BLOCK")
        self.assertEqual(report["exit_code"], 2)

        med_only = [{**findings[0], "severity": "MEDIUM"}]
        med_report = evaluate(med_only, self.policy, {"exceptions": []})
        self.assertEqual(med_report["decision"], "ALLOW_WITH_WARNINGS")
        self.assertEqual(med_report["exit_code"], 0)

    def test_valid_exception_exempts_and_expired_exception_blocks(self) -> None:
        finding = [
            {
                "id": "ZAP-10038",
                "tool": "owasp-zap",
                "component": "http://webmail:8000/metrics",
                "severity": "HIGH",
                "description": "CSP header issue",
                "remediation": "Add CSP",
                "scan_timestamp": "2026-12-09T00:00:00Z",
            }
        ]
        valid_exc = {
            "exceptions": [
                {
                    "id": "ZAP-10038",
                    "tool": "owasp-zap",
                    "component": "/metrics",
                    "justification": "Internal telemetry endpoint only",
                    "expiration_date": "2099-12-31",
                    "reviewer": "secops@webmail.local",
                }
            ]
        }
        allowed = evaluate(finding, self.policy, valid_exc)
        self.assertEqual(allowed["decision"], "ALLOW")
        self.assertEqual(allowed["exempted_findings"], 1)

        expired_exc = {
            "exceptions": [
                {
                    **valid_exc["exceptions"][0],
                    "expiration_date": "2020-01-01",
                }
            ]
        }
        blocked = evaluate(finding, self.policy, expired_exc)
        self.assertEqual(blocked["decision"], "BLOCK")

    def test_parsers_redact_secrets_and_normalize_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            gitleaks_file = tmp_dir / "gitleaks.json"
            gitleaks_file.write_text(
                json.dumps(
                    [
                        {
                            "RuleID": "generic-api-key",
                            "File": "app/bad.py",
                            "StartLine": 12,
                            "Description": "Hardcoded test secret",
                            "Secret": "DO_NOT_LEAK_THIS_SECRET_VALUE",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            parsed = parse_gitleaks(gitleaks_file, "2026-12-09T00:00:00Z", "CRITICAL")
            self.assertEqual(len(parsed), 1)
            self.assertNotIn("DO_NOT_LEAK_THIS_SECRET_VALUE", json.dumps(parsed))

            semgrep_file = tmp_dir / "semgrep.json"
            semgrep_file.write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "check_id": "webmail.python.sql-string-formatting",
                                "path": "app/db.py",
                                "start": {"line": 44},
                                "extra": {"message": "SQL formatting", "severity": "ERROR"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(len(parse_semgrep(semgrep_file, "2026-12-09T00:00:00Z")), 1)

            trivy_file = tmp_dir / "trivy.json"
            trivy_file.write_text(
                json.dumps(
                    {
                        "Results": [
                            {
                                "Target": "requirements.txt",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2024-0001",
                                        "PkgName": "urllib3",
                                        "InstalledVersion": "1.26.0",
                                        "FixedVersion": "2.2.2",
                                        "Severity": "HIGH",
                                        "Title": "Sample CVE",
                                    }
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(len(parse_trivy(trivy_file, "trivy-sca", "2026-12-09T00:00:00Z")), 1)

            zap_file = tmp_dir / "zap.json"
            zap_file.write_text(
                json.dumps(
                    {
                        "site": [
                            {
                                "@name": "http://webmail:8000",
                                "alerts": [
                                    {
                                        "pluginid": "10020",
                                        "name": "Missing Anti-clickjacking Header",
                                        "riskcode": "2",
                                        "solution": "Set X-Frame-Options",
                                        "instances": [{"uri": "http://webmail:8000/login"}],
                                    }
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(len(parse_zap(zap_file, "2026-12-09T00:00:00Z")), 1)

    def test_missing_required_report_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            paths = {
                "semgrep": tmp_dir / "missing-semgrep.json",
                "trivy-sca": None,
                "trivy-image": None,
                "gitleaks": None,
                "owasp-zap": None,
            }
            findings, tools = collect_findings(
                report_paths=paths,
                required_tools={"semgrep", "gitleaks"},
                timestamp="2026-12-09T00:00:00Z",
            )
            self.assertEqual(tools, [])
            self.assertEqual(len(findings), 2)
            self.assertTrue(all(f["tool"] == "policy-gate" for f in findings))
            self.assertEqual({f["severity"] for f in findings}, {"CRITICAL"})
            self.assertTrue(any("SEMGREP" in f["id"] for f in findings))
            self.assertTrue(any("GITLEAKS" in f["id"] for f in findings))

            report = evaluate(findings, self.policy, {"exceptions": []})
            self.assertEqual(report["decision"], "BLOCK")
            self.assertEqual(report["exit_code"], 2)

    def test_corrupt_required_report_fails_closed_but_optional_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            corrupt = tmp_dir / "semgrep.json"
            corrupt.write_text("{not valid json", encoding="utf-8")
            paths = {
                "semgrep": corrupt,
                "trivy-sca": None,
                "trivy-image": None,
                "gitleaks": None,
                "owasp-zap": None,
            }
            required_findings, _ = collect_findings(paths, {"semgrep"}, "2026-12-09T00:00:00Z")
            self.assertEqual(len(required_findings), 1)
            self.assertIn("invalid report", required_findings[0]["description"])

            optional_findings, tools = collect_findings(paths, set(), "2026-12-09T00:00:00Z")
            self.assertEqual(optional_findings, [])
            self.assertEqual(tools, [])

            with self.assertRaises(ValueError):
                collect_findings(paths, {"unknown-scanner"}, "2026-12-09T00:00:00Z")


if __name__ == "__main__":
    unittest.main()
