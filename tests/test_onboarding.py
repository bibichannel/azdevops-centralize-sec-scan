"""Preview-mode tests of scripts/onboard_azure.py (no Azure DevOps needed)."""
from __future__ import annotations

import subprocess
import sys
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_generator import BASE, ROOT, registry  # noqa: E402


def onboard(app_yaml: str, *extra: str, sec_project: str | None = None):
    reg = registry(BASE + textwrap.indent(textwrap.dedent(app_yaml), "  "))
    cmd = [sys.executable, str(ROOT / "scripts" / "onboard_azure.py"), "--org", "https://dev.azure.com/acme/",
           "--app", "dev-02", "--registry", str(reg), *extra]
    if sec_project:
        cmd += ["--sec-project", sec_project]
    return subprocess.run(cmd, capture_output=True, text=True)


class TestOnboarding(unittest.TestCase):
    def test_envelope_app_needs_pipeline_reviewers(self):
        r = onboard("- name: dev-02\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--pipeline-reviewers", r.stderr)

    def test_envelope_app(self):
        r = onboard("- name: dev-02\n", "--pipeline-reviewers", "security@acme.com", sec_project="Proj")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        self.assertIn("az pipelines create --name sec-dev-02-pr", out)
        self.assertIn("az pipelines create --name sec-dev-02-full", out)
        self.assertNotIn("sec-dev-02-ci", out)                       # the app pipeline does the push scan
        self.assertIn("--project Proj --repository cisd-security ", out)
        self.assertIn("az repos policy build create", out)
        self.assertIn("--build-definition-id '<sec-dev-02-pr-id>'", out)
        self.assertIn("az repos policy required-reviewer create", out)
        self.assertIn("--path-filter /azure-pipelines.yml --required-reviewer-ids security@acme.com", out)
        self.assertIn("apps/dev-02/app-pipeline.yml", out)

    def test_managed_app_gets_ci_pipeline_and_no_reviewer_policy(self):
        r = onboard("- name: dev-02\n  pipeline: managed\n", sec_project="Proj")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("az pipelines create --name sec-dev-02-ci", r.stdout)
        self.assertNotIn("required-reviewer", r.stdout)

    def test_security_project_defaults_to_registry(self):
        r = onboard("- name: dev-02\n  pipeline: managed\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--project Sec --repository cisd-security ", r.stdout)   # full scan next to cisd-security

    def test_app_in_other_project_only_pr_pipeline_goes_there(self):
        r = onboard("- name: dev-02\n  project: Shop\n  pipeline: managed\n", sec_project="Security Team")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("az pipelines create --name sec-dev-02-pr --folder-path '\\security\\dev-02' --project Shop "
                      "--repository https://dev.azure.com/acme/Security%20Team/_git/cisd-security", r.stdout)
        self.assertIn("az repos policy build create --project Shop", r.stdout)
        for mode in ("ci", "full"):
            self.assertIn(f"az pipelines create --name sec-dev-02-{mode} --folder-path '\\security\\dev-02' "
                          "--project 'Security Team' --repository cisd-security ", r.stdout)
        self.assertIn("give 'Security Team Build Service (acme)' access to project 'Shop'", r.stdout)
        self.assertIn("give 'Shop Build Service (acme)' access to project 'Security Team'", r.stdout)


if __name__ == "__main__":
    unittest.main()
