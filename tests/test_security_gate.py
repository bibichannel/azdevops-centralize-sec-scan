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
            "check_id": "cicd.python.requests-without-timeout",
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
        self.tools_dir = ROOT / "tools"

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

    def run_gate(self, mode="pr", extra=None, env_azure=False, tools=None, repo="dev-01"):
        argv = [
            "--policy", str(self.policy),
            "--exceptions", str(self.exceptions),
            "--tools-dir", str(self.tools_dir),
            "--reports-dir", str(self.reports),
            "--mode", mode,
            "--repo-name", repo,
            "--today", TODAY,
        ]
        if "--validate-only" not in (extra or []):
            argv += ["--tools", " ".join(tools or ["gitleaks", "semgrep", "trivy"])]
        argv += extra or []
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
              gitleaks: {}
              semgrep: {}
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
              gitleaks: {}
              semgrep: {}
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
              gitleaks: {}
              semgrep: {}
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
        self.write_policy("version: 1\nenforcement: {pr: audit}\ntools: {gitleaks: {}, semgrep: {}, trivy: {}}\n")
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


CHECKOV_SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "checkov",
                    "rules": [
                        {"id": "CKV_DOCKER_2", "shortDescription": {"text": "Ensure HEALTHCHECK"}},
                        {"id": "CKV_AZURE_1", "properties": {"security-severity": "9.1"}},
                        {"id": "CKV_K8S_1", "defaultConfiguration": {"level": "note"}},
                    ],
                }
            },
            "results": [
                {
                    "ruleId": "CKV_DOCKER_2",
                    "ruleIndex": 0,
                    "level": "error",
                    "message": {"text": "Ensure that HEALTHCHECK instructions have been added"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "Dockerfile"}, "region": {"startLine": 1}}}],
                },
                {
                    "ruleId": "CKV_AZURE_1",
                    "message": {"text": "critical by score"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/src/infra/main.tf"}, "region": {"startLine": 7}}}],
                    "suppressions": [{"kind": "inSource"}],
                },
                {"ruleId": "CKV_K8S_1", "message": {"text": "note level"}},
            ],
        }
    ],
}

SARIF_POLICY = """
version: 1
tools:
  gitleaks: {}
  semgrep: {}
  trivy: {}
  checkov: {fail_on: [CRITICAL], warn_on: [HIGH, MEDIUM]}
"""


class TestSarifPlugins(GateTestCase):
    TOOLS = ["gitleaks", "semgrep", "trivy", "checkov"]

    def test_generic_sarif_severity_mapping(self):
        self.write_policy(SARIF_POLICY)
        self.clean_reports()
        self.write_report("checkov", CHECKOV_SARIF)
        self.assertEqual(self.run_gate(tools=self.TOOLS), 1)
        by_rule = {f["rule_id"]: f for f in self.result["findings"]}
        self.assertEqual(by_rule["CKV_AZURE_1"]["severity"], "CRITICAL")   # security-severity 9.1
        self.assertEqual(by_rule["CKV_AZURE_1"]["status"], "blocking")
        self.assertEqual(by_rule["CKV_AZURE_1"]["path"], "infra/main.tf")  # /src/ prefix stripped
        self.assertEqual(by_rule["CKV_DOCKER_2"]["severity"], "HIGH")      # level error
        self.assertEqual(by_rule["CKV_DOCKER_2"]["status"], "warning")
        self.assertEqual(by_rule["CKV_K8S_1"]["severity"], "LOW")          # rule default level note
        notes = (self.reports / "security-summary.md").read_text()
        self.assertIn("tool-side suppression ignored", notes)

    def test_sarif_exception_by_rule_and_path(self):
        self.write_policy(SARIF_POLICY)
        self.clean_reports()
        self.write_report("checkov", CHECKOV_SARIF)
        self.write_exceptions(
            """
            exceptions:
              - {tool: checkov, id: CKV_AZURE_1, path: "infra/*.tf", reason: r, approved_by: a, expires: 2027-01-01}
            """
        )
        self.assertEqual(self.run_gate(tools=self.TOOLS), 0)

    def test_tool_without_policy_fails_closed(self):
        self.write_policy("version: 1\ntools: {gitleaks: {}, semgrep: {}, trivy: {}}\n")
        self.clean_reports()
        self.write_report("checkov", CHECKOV_SARIF)
        self.assertEqual(self.run_gate(tools=self.TOOLS), 2)
        self.assertIn("no policy", self.result["tool_errors"][0])

    def test_unknown_tool_is_config_error(self):
        self.clean_reports()
        self.assertEqual(self.run_gate(tools=["gitleaks", "nosuchtool"]), 2)
        self.assertIn("unknown tool", self.stderr)

    def test_invalid_sarif_is_error(self):
        self.write_policy(SARIF_POLICY)
        self.clean_reports()
        self.write_report("checkov", {"not": "sarif"})
        self.assertEqual(self.run_gate(tools=self.TOOLS), 2)

    def test_only_selected_tools_are_evaluated(self):
        self.write_report("gitleaks", [])
        self.assertEqual(self.run_gate(tools=["gitleaks"]), 0)
        self.assertEqual(list(self.result["counts"]), ["gitleaks"])


class TestPerRepoConfiguration(GateTestCase):
    def test_repo_policy_override(self):
        override = self.dir / "dev-04.yaml"
        override.write_text("version: 1\nenforcement: {pr: audit}\ntools:\n  trivy: {warn_on: [HIGH, MEDIUM]}\n")
        self.clean_reports()
        self.write_report("trivy", TRIVY_CRITICAL)
        self.assertEqual(self.run_gate(extra=["--repo-policy", str(override)], repo="dev-04"), 0)
        self.assertEqual(self.result["decision"], "PASSED_AUDIT")
        self.assertIn("policies/repos/dev-04.yaml", (self.reports / "security-summary.md").read_text())
        # fail_on is inherited from the base policy, warn_on overridden
        self.assertEqual(self.result["counts"]["trivy"], {"blocking": 1, "warning": 1, "info": 0, "suppressed": 0})

    def test_missing_repo_policy_is_ignored(self):
        self.clean_reports()
        self.assertEqual(self.run_gate(extra=["--repo-policy", str(self.dir / "nope.yaml")]), 0)

    def test_repo_policy_cannot_change_exception_rules(self):
        override = self.dir / "x.yaml"
        override.write_text("version: 1\nexceptions: {max_validity_days: 3650}\n")
        self.clean_reports()
        self.assertEqual(self.run_gate(extra=["--repo-policy", str(override)]), 2)

    def test_repo_exceptions_are_scoped_to_the_repo(self):
        repo_exc = self.dir / "dev-01.yaml"
        repo_exc.write_text(
            "exceptions:\n"
            "  - {tool: trivy, id: CVE-2020-14343, repos: [some-other-repo], reason: r, approved_by: a, expires: 2027-01-01}\n"
        )
        self.clean_reports()
        self.write_report("trivy", TRIVY_CRITICAL)
        # `repos:` is overridden by the file scope -> applies to dev-01
        self.assertEqual(self.run_gate(extra=["--repo-exceptions", str(repo_exc)], repo="dev-01"), 0)
        self.assertIn("exceptions/dev-01.yaml", json.dumps(self.result["findings"]))

    def test_exception_for_unknown_tool_is_error(self):
        self.write_exceptions("exceptions:\n  - {tool: nosuch, id: X, reason: r, approved_by: a, expires: 2027-01-01}\n")
        self.assertEqual(self.run_gate(extra=["--validate-only"]), 2)


class TestTrivyImageReport(GateTestCase):
    def test_secrets_and_misconfigurations_are_parsed(self):
        report = {"Results": [
            {"Target": "/app/.env", "Secrets": [{"RuleID": "aws-access-key-id", "Severity": "CRITICAL",
                                                 "Title": "AWS Access Key ID", "StartLine": 2}]},
            {"Target": "Dockerfile", "Misconfigurations": [
                {"ID": "DS002", "Severity": "HIGH", "Title": "Image user should not be root", "Status": "FAIL"},
                {"ID": "DS001", "Severity": "MEDIUM", "Title": "passes", "Status": "PASS"}]},
        ]}
        self.write_report("trivy-image", report)
        self.assertEqual(self.run_gate(tools=["trivy-image"]), 1)
        by_rule = {f["rule_id"]: f for f in self.result["findings"]}
        self.assertEqual(by_rule["aws-access-key-id"]["status"], "blocking")
        self.assertEqual(by_rule["aws-access-key-id"]["line"], 2)
        self.assertEqual(by_rule["DS002"]["status"], "warning")
        self.assertNotIn("DS001", by_rule, "passed checks are not findings")

    def test_unfixed_os_cve_is_warning_for_images(self):
        report = {"Results": [{"Target": "img", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "PkgName": "zlib", "InstalledVersion": "1", "Severity": "CRITICAL"}]}]}
        self.write_report("trivy-image", report)
        self.assertEqual(self.run_gate(tools=["trivy-image"]), 0)
        self.assertEqual(self.result["counts"]["trivy-image"]["warning"], 1)


class TestToolDiscovery(unittest.TestCase):
    def make_tool(self, root, name, env):
        d = root / name
        d.mkdir()
        (d / "run.sh").write_text("#!/bin/sh\n")
        (d / "tool.env").write_text(env)

    def test_repo_tools_are_valid(self):
        tools = gate.discover_tools(ROOT / "tools")
        self.assertEqual(tools["gitleaks"], "gitleaks")
        self.assertEqual(tools["checkov"], "sarif")
        self.assertNotIn("_template", tools)

    def test_latest_tag_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_tool(Path(tmp), "foo", "TOOL_IMAGE=foo/bar:latest\nTOOL_FORMAT=sarif\n")
            with self.assertRaises(gate.GateConfigError):
                gate.discover_tools(Path(tmp))

    def test_untagged_image_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_tool(Path(tmp), "foo", "TOOL_IMAGE=registry:5000/foo/bar\nTOOL_FORMAT=sarif\n")
            with self.assertRaises(gate.GateConfigError):
                gate.discover_tools(Path(tmp))

    def test_unknown_format_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_tool(Path(tmp), "foo", "TOOL_IMAGE=foo/bar:1.0\nTOOL_FORMAT=xml\n")
            with self.assertRaises(gate.GateConfigError):
                gate.discover_tools(Path(tmp))


class TestKillSwitches(GateTestCase):
    def switches(self, text):
        path = self.dir / "switches.yaml"
        path.write_text(textwrap.dedent(text))
        return ["--switches", str(path)]

    def findings(self):
        self.write_report("gitleaks", GITLEAKS_FINDING)
        self.write_report("semgrep", SEMGREP_FINDINGS)
        self.write_report("trivy", TRIVY_CRITICAL)

    def status(self):
        return {f["rule_id"]: (f["status"], f["exception_ref"]) for f in self.result["findings"]}

    def test_rule_off_suppresses_only_that_rule(self):
        self.findings()
        extra = self.switches("""
            switches:
              - tool: semgrep
                rule: python.lang.security.audit.subprocess-shell-true
                action: off
                reason: rule regression
                approved_by: lead@example.com
                expires: 2026-12-20
        """)
        self.assertEqual(self.run_gate(extra=extra), 1)  # gitleaks + trivy still block
        st = self.status()
        self.assertEqual(st["python.lang.security.audit.subprocess-shell-true"][0], "suppressed")
        self.assertIn("switches.yaml#1", st["python.lang.security.audit.subprocess-shell-true"][1])
        self.assertEqual(st["github-pat"][0], "blocking")
        self.assertIn("Kill switches in effect", (self.reports / "security-summary.md").read_text())

    def test_app_audit_downgrades_blocking_findings_of_that_app_only(self):
        self.findings()
        extra = self.switches("""
            switches:
              - app: dev-03
                action: audit
                reason: hotfix
                approved_by: lead@example.com
                expires: 2026-12-10
        """)
        self.assertEqual(self.run_gate(extra=extra, repo="dev-03"), 0)
        self.assertTrue(all(s == "warning" for s, _ in self.status().values() if s != "info"))
        self.assertEqual(self.run_gate(extra=extra, repo="dev-01"), 1)   # other apps unaffected

    def test_tool_off_skips_the_tool_even_without_report(self):
        self.write_report("gitleaks", [])
        self.write_report("trivy", {"Results": []})
        extra = self.switches("""
            switches:
              - tool: semgrep
                action: off
                reason: semgrep image broken
                approved_by: lead@example.com
                expires: 2026-12-03
        """)
        self.assertEqual(self.run_gate(extra=extra), 0, self.stdout)
        self.assertIn("off */semgrep", self.stdout)
        self.assertIn("switched off", (self.reports / "security-summary.md").read_text())

    def test_switch_never_hides_scanner_errors(self):
        self.write_report("gitleaks", None, status="1")
        self.write_report("semgrep", {"results": [], "errors": []})
        self.write_report("trivy", {"Results": []})
        extra = self.switches("""
            switches:
              - tool: gitleaks
                action: audit
                reason: noisy
                approved_by: lead@example.com
                expires: 2026-12-10
        """)
        self.assertEqual(self.run_gate(extra=extra), 2)

    def test_expired_switch_is_ignored(self):
        self.findings()
        extra = self.switches("""
            switches:
              - app: dev-01
                action: audit
                reason: old incident
                approved_by: lead@example.com
                expires: 2026-11-01
        """)
        self.assertEqual(self.run_gate(extra=extra), 1)

    def test_invalid_switches(self):
        cases = {
            "more than 30 days": "- {tool: semgrep, action: audit, reason: r, approved_by: a, expires: 2027-02-01}",
            "needs 'app' and/or 'tool'": "- {action: audit, reason: r, approved_by: a, expires: 2026-12-10}",
            "needs a 'tool'": "- {app: dev-01, action: off, reason: r, approved_by: a, expires: 2026-12-10}",
            "requires 'tool'": "- {app: dev-01, rule: x, action: audit, reason: r, approved_by: a, expires: 2026-12-10}",
            "unknown tool": "- {tool: nosuch, action: audit, reason: r, approved_by: a, expires: 2026-12-10}",
            "action must be": "- {tool: semgrep, action: disable, reason: r, approved_by: a, expires: 2026-12-10}",
            "missing required": "- {tool: semgrep, action: audit, expires: 2026-12-10}",
        }
        for expected, entry in cases.items():
            with self.subTest(expected):
                self.clean_reports()
                extra = self.switches("switches:\n  " + entry + "\n")
                self.assertEqual(self.run_gate(extra=extra), 2)
                self.assertIn(expected, self.stderr)

    def test_unknown_app_rejected_when_apps_known(self):
        path = self.dir / "s.yaml"
        path.write_text("switches:\n  - {app: nope, action: audit, reason: r, approved_by: a, expires: 2026-12-10}\n")
        with self.assertRaisesRegex(gate.GateConfigError, "unknown app"):
            gate.load_switches(path, gate.dt.date(2026, 12, 1), known_apps=["dev-01"])

    def test_repository_switches_file_is_valid(self):
        gate.load_switches(ROOT / "policies" / "switches.yaml", gate.dt.date.today(),
                           known_tools=gate.discover_tools(ROOT / "tools"))


class TestMetricsAndTarget(GateTestCase):
    def test_metrics_written(self):
        self.clean_reports()
        (self.reports / "semgrep.duration").write_text("12\n")
        gate.os.environ["CICD_ENVELOPE_VERSION"] = "2.0.0"
        try:
            self.assertEqual(self.run_gate(extra=["--target", "source"]), 0)
        finally:
            gate.os.environ.pop("CICD_ENVELOPE_VERSION")
        m = json.loads((self.reports / "metrics.json").read_text())
        self.assertEqual((m["schema"], m["app"], m["target"], m["decision"]), (1, "dev-01", "source", "PASSED"))
        self.assertEqual(m["tools"]["semgrep"]["duration_seconds"], 12.0)
        self.assertIsNone(m["tools"]["gitleaks"]["duration_seconds"])
        self.assertEqual(m["envelope_version"], "2.0.0")
        self.assertEqual(self.result["target"], "source")

    def test_no_tools_passes_with_note(self):
        argv = ["--policy", str(self.policy), "--tools-dir", str(self.tools_dir), "--reports-dir", str(self.reports),
                "--mode", "ci", "--repo-name", "dev-01", "--tools", "", "--target", "image", "--today", TODAY]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(gate.main(argv), 0)
        self.assertIn("no scanner enabled", (self.reports / "security-summary.md").read_text())


if __name__ == "__main__":
    unittest.main()
