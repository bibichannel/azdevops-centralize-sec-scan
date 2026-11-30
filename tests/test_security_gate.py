"""Unit tests for scripts/security_gate.py."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import security_gate as gate  # noqa: E402

TODAY = "2026-12-01"
POLICY = ROOT / "policies" / "security-gates.yaml"

TRIVY_CRITICAL = {
    "Results": [
        {
            "Target": "requirements.txt",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2020-14343",
                    "PkgName": "PyYAML",
                    "InstalledVersion": "5.3",
                    "FixedVersion": "5.4",
                    "Severity": "CRITICAL",
                    "Title": "arbitrary code execution",
                },
                {
                    "VulnerabilityID": "CVE-2099-0001",
                    "PkgName": "requests",
                    "InstalledVersion": "2.0",
                    "FixedVersion": "",
                    "Severity": "HIGH",
                    "Title": "something high",
                },
            ],
        }
    ]
}
SEMGREP_FINDINGS = {
    "results": [
        {
            "check_id": "python.lang.security.audit.subprocess-shell-true",
            "path": "app.py",
            "start": {"line": 10},
            "extra": {"severity": "ERROR", "message": "shell=True | dangerous", "metadata": {}},
        },
        {
            "check_id": "sec01.python.requests-without-timeout",
            "path": "./client.py",
            "start": {"line": 3},
            "extra": {"severity": "WARNING", "message": "no timeout"},
        },
    ],
    "errors": [{"level": "warn", "message": "Syntax error in legacy.py"}],
}
GITLEAKS_FINDING = [
    {
        "RuleID": "github-pat",
        "Description": "GitHub Personal Access Token",
        "File": "config/settings.py",
        "StartLine": 4,
        "Commit": "abcdef1234567890",
        "Fingerprint": "abcdef1234567890:config/settings.py:github-pat:4",
        "Secret": "REDACTED",
    }
]


class GateTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.reports = self.dir / "reports"
        self.reports.mkdir()
        self.exceptions = self.dir / "exceptions.yaml"
        self.exceptions.write_text("exceptions: []\n")
        self.policy = POLICY

    def tearDown(self):
        self.tmp.cleanup()

    # helpers -------------------------------------------------------------
    def write_report(self, tool, data, status="0"):
        if data is not None:
            text = data if isinstance(data, str) else json.dumps(data)
            (self.reports / f"{tool}.json").write_text(text)
        if status is not None:
            (self.reports / f"{tool}.status").write_text(status + "\n")

    def clean_reports(self):
        self.write_report("gitleaks", [])
        self.write_report("semgrep", {"results": [], "errors": []})
        self.write_report("trivy", {"Results": []})

    def write_exceptions(self, text):
        self.exceptions.write_text(textwrap.dedent(text))

    def write_policy(self, text):
        self.policy = self.dir / "policy.yaml"
        self.policy.write_text(textwrap.dedent(text))

    def run_gate(self, mode="pr", extra=None, env_azure=False):
        argv = [
            "--policy", str(self.policy),
            "--exceptions", str(self.exceptions),
            "--reports-dir", str(self.reports),
            "--mode", mode,
            "--repo-name", "YourProject/dev-01",
            "--today", TODAY,
        ] + (extra or [])
        out, err = io.StringIO(), io.StringIO()
        old = gate.os.environ.get("TF_BUILD")
        if env_azure:
            gate.os.environ["TF_BUILD"] = "True"
        else:
            gate.os.environ.pop("TF_BUILD", None)
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = gate.main(argv)
        finally:
            if old is None:
                gate.os.environ.pop("TF_BUILD", None)
            else:
                gate.os.environ["TF_BUILD"] = old
        self.stdout, self.stderr = out.getvalue(), err.getvalue()
        result = self.reports / "gate-result.json"
        self.result = json.loads(result.read_text()) if result.exists() else None
        return code


class TestDecisions(GateTestCase):
    def test_clean_reports_pass(self):
        self.clean_reports()
        self.assertEqual(self.run_gate(), 0)
        self.assertEqual(self.result["decision"], "PASSED")
        self.assertTrue((self.reports / "security-summary.md").exists())

    def test_trivy_critical_blocks_high_warns(self):
        self.clean_reports()
        self.write_report("trivy", TRIVY_CRITICAL)
        self.assertEqual(self.run_gate(), 1)
        self.assertEqual(self.result["decision"], "FAILED")
        self.assertEqual(self.result["counts"]["trivy"], {"blocking": 1, "warning": 1, "info": 0, "suppressed": 0})

    def test_semgrep_error_blocks_warning_warns(self):
        self.clean_reports()
        self.write_report("semgrep", SEMGREP_FINDINGS)
        self.assertEqual(self.run_gate(), 1)
        counts = self.result["counts"]["semgrep"]
        self.assertEqual((counts["blocking"], counts["warning"]), (1, 1))
        paths = {f["path"] for f in self.result["findings"]}
        self.assertIn("client.py", paths, "leading ./ must be stripped")

    def test_any_secret_blocks(self):
        self.clean_reports()
        self.write_report("gitleaks", GITLEAKS_FINDING)
        self.assertEqual(self.run_gate(), 1)
        self.assertEqual(self.result["findings"][0]["severity"], "CRITICAL")

    def test_empty_gitleaks_file_means_no_findings(self):
        self.clean_reports()
        self.write_report("gitleaks", "")
        self.assertEqual(self.run_gate(), 0)

    def test_audit_mode_reports_but_passes(self):
        self.write_policy(
            """
            version: 1
            enforcement: {pr: audit, ci: enforce, full: enforce}
            tools:
              trivy: {fail_on: [CRITICAL]}
            """
        )
        self.clean_reports()
        self.write_report("trivy", TRIVY_CRITICAL)
        self.assertEqual(self.run_gate(mode="pr"), 0)
        self.assertEqual(self.result["decision"], "PASSED_AUDIT")
        self.assertEqual(self.run_gate(mode="ci"), 1)

    def test_unfixed_is_warning(self):
        self.write_policy(
            """
            version: 1
            tools:
              trivy: {fail_on: [CRITICAL, HIGH], unfixed_is_warning: true}
            """
        )
        self.clean_reports()
        self.write_report("trivy", TRIVY_CRITICAL)
        self.assertEqual(self.run_gate(), 1)  # the fixable CRITICAL still blocks
        self.assertEqual(self.result["counts"]["trivy"]["warning"], 1)  # unfixed HIGH downgraded

    def test_disabled_tool_is_ignored(self):
        self.write_policy(
            """
            version: 1
            tools:
              trivy: {enabled: false}
            """
        )
        self.write_report("gitleaks", [])
        self.write_report("semgrep", {"results": []})
        self.assertEqual(self.run_gate(), 0)
        self.assertNotIn("trivy", self.result["counts"])


class TestFailClosed(GateTestCase):
    def test_missing_report_is_error(self):
        self.clean_reports()
        (self.reports / "trivy.json").unlink()
        self.assertEqual(self.run_gate(), 2)
        self.assertEqual(self.result["decision"], "ERROR")

    def test_missing_status_is_error(self):
        self.clean_reports()
        (self.reports / "semgrep.status").unlink()
        self.assertEqual(self.run_gate(), 2)

    def test_scanner_error_is_error_even_in_audit(self):
        self.write_policy("version: 1\nenforcement: {pr: audit}\n")
        self.clean_reports()
        self.write_report("semgrep", {"results": []}, status="2")
        self.assertEqual(self.run_gate(), 2)

    def test_invalid_json_is_error(self):
        self.clean_reports()
        self.write_report("trivy", "{not json")
        self.assertEqual(self.run_gate(), 2)


class TestExceptions(GateTestCase):
    def test_exception_suppresses_matching_finding(self):
        self.clean_reports()
        self.write_report("trivy", TRIVY_CRITICAL)
        self.write_exceptions(
            """
            exceptions:
              - tool: trivy
                id: CVE-2020-14343
                package: pyyaml
                repos: [dev-01]
                reason: accepted
                approved_by: security
                ticket: SEC-1
                expires: 2027-01-31
            """
        )
        self.assertEqual(self.run_gate(), 0)
        suppressed = [f for f in self.result["findings"] if f["status"] == "suppressed"]
        self.assertEqual(len(suppressed), 1)
        self.assertIn("SEC-1", suppressed[0]["exception_ref"])

    def test_exception_for_other_repo_does_not_apply(self):
        self.clean_reports()
        self.write_report("trivy", TRIVY_CRITICAL)
        self.write_exceptions(
            """
            exceptions:
              - {tool: trivy, id: CVE-2020-14343, repos: [dev-02], reason: r, approved_by: a, expires: 2027-01-31}
            """
        )
        self.assertEqual(self.run_gate(), 1)

    def test_expired_exception_is_not_applied_and_reported(self):
        self.clean_reports()
        self.write_report("trivy", TRIVY_CRITICAL)
        self.write_exceptions(
            """
            exceptions:
              - {tool: trivy, id: CVE-2020-14343, reason: old, approved_by: a, expires: 2026-11-01}
            """
        )
        self.assertEqual(self.run_gate(), 1)
        summary = (self.reports / "security-summary.md").read_text()
        self.assertIn("Expired exceptions", summary)

    def test_exception_too_long_is_config_error(self):
        self.clean_reports()
        self.write_exceptions(
            """
            exceptions:
              - {tool: trivy, id: CVE-1, reason: r, approved_by: a, expires: 2030-01-01}
            """
        )
        self.assertEqual(self.run_gate(), 2)
        self.assertIn("time-boxed", self.stderr)

    def test_gitleaks_exception_requires_fingerprint(self):
        self.clean_reports()
        self.write_exceptions(
            """
            exceptions:
              - {tool: gitleaks, id: github-pat, reason: r, approved_by: a, expires: 2027-01-01}
            """
        )
        self.assertEqual(self.run_gate(), 2)
        self.assertIn("fingerprint", self.stderr)

    def test_gitleaks_commit_independent_fingerprint(self):
        self.clean_reports()
        self.write_report("gitleaks", GITLEAKS_FINDING)
        self.write_exceptions(
            """
            exceptions:
              - {tool: gitleaks, fingerprint: "config/settings.py:github-pat:4", reason: fake token, approved_by: a, expires: 2027-01-01}
            """
        )
        self.assertEqual(self.run_gate(), 0)

    def test_missing_required_fields(self):
        self.write_exceptions("exceptions:\n  - {tool: trivy, id: CVE-1}\n")
        self.assertEqual(self.run_gate(extra=["--validate-only"]), 2)


class TestPolicyValidation(GateTestCase):
    def test_repo_policy_is_valid(self):
        self.assertEqual(self.run_gate(extra=["--validate-only"]), 0)

    def test_overlapping_severity_is_error(self):
        self.write_policy("version: 1\ntools:\n  trivy: {fail_on: [HIGH], warn_on: [HIGH]}\n")
        self.assertEqual(self.run_gate(extra=["--validate-only"]), 2)

    def test_unknown_severity_is_error(self):
        self.write_policy("version: 1\ntools:\n  trivy: {fail_on: [SEVERE]}\n")
        self.assertEqual(self.run_gate(extra=["--validate-only"]), 2)

    def test_wrong_version_is_error(self):
        self.write_policy("version: 2\n")
        self.assertEqual(self.run_gate(extra=["--validate-only"]), 2)


class TestOutput(GateTestCase):
    def test_azure_annotations_and_summary(self):
        self.clean_reports()
        self.write_report("semgrep", SEMGREP_FINDINGS)
        (self.reports / "scan-context.json").write_text(
            json.dumps({"description": "PR !7 dev -> main", "neutralized_files": [".semgrepignore"]})
        )
        self.assertEqual(self.run_gate(env_azure=True), 1)
        self.assertIn("##vso[task.logissue type=error;sourcepath=app.py;linenumber=10]", self.stdout)
        self.assertIn("##vso[task.logissue type=warning;sourcepath=client.py;linenumber=3]", self.stdout)
        self.assertIn("##vso[task.uploadsummary]", self.stdout)
        summary = (self.reports / "security-summary.md").read_text()
        self.assertIn("shell=True \\| dangerous", summary, "pipes must be escaped in markdown tables")
        self.assertIn("suppression files were ignored", summary)
        self.assertIn("Syntax error in legacy.py", summary)

    def test_no_vso_outside_azure(self):
        self.clean_reports()
        self.write_report("trivy", TRIVY_CRITICAL)
        self.run_gate(env_azure=False)
        self.assertNotIn("##vso", self.stdout)


if __name__ == "__main__":
    unittest.main()
