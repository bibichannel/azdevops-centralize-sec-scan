"""Tests for scripts/generate_pipelines.py (app registry -> per-app pipelines)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import generate_pipelines as gen  # noqa: E402
import security_gate as gate  # noqa: E402

TOOLS = gate.discover_tools(ROOT / "tools")


def registry(text: str) -> Path:
    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write(textwrap.dedent(text))
    tmp.close()
    return Path(tmp.name)


BASE = """
version: 1
defaults:
  project: Proj
  ci_branches: [dev, main]
  settings:
    DIFF_AWARE: true
    SEMGREP_RULESETS: [p/python]
apps:
"""


class TestRegistry(unittest.TestCase):
    def load(self, apps_yaml: str):
        return gen.load_registry(registry(BASE + textwrap.indent(textwrap.dedent(apps_yaml), "  ")), TOOLS)

    def test_defaults_and_overrides(self):
        apps = self.load(
            """
            - name: dev-02
            - name: dev-03
              repository: payments-api
              project: Other
              ci_branches: [develop]
              extra_tools: [checkov]
              settings: {SEMGREP_RULESETS: [p/python, p/django]}
            """
        )
        a, b = apps
        self.assertEqual((a.repo_path, a.tools, a.ci_branches), ("Proj/dev-02", ["gitleaks", "semgrep", "trivy"], ["dev", "main"]))
        self.assertEqual(b.repo_path, "Other/payments-api")
        self.assertEqual(b.tools, ["gitleaks", "semgrep", "trivy", "checkov"])
        self.assertEqual(b.settings, {"DIFF_AWARE": "true", "SEMGREP_RULESETS": "p/python p/django"})

    def test_hashed_cron_minute_is_stable_and_spread(self):
        apps = self.load("- name: a1\n- name: a2\n- name: a3\n- name: a4\n")
        minutes = {a.full_scan_cron.split()[0] for a in apps}
        self.assertGreater(len(minutes), 1)
        self.assertEqual(apps[0].full_scan_cron, self.load("- name: a1\n")[0].full_scan_cron)

    def test_errors(self):
        cases = {
            "unknown tool": "- name: x\n  tools: [gitleaks, nosuch]\n",
            "duplicate app name": "- name: x\n- name: x\n",
            "must match": "- name: Bad_Name\n",
            "UPPER_SNAKE_CASE": "- name: x\n  settings: {lowercase: 1}\n",
            "reserved": "- name: x\n  settings: {SCAN_MODE: full}\n",
            "unknown key": "- name: x\n  tool: [gitleaks]\n",
            "ci_branches": "- name: x\n  ci_branches: []\n",
            "scalar or a list": "- name: x\n  settings: {FOO: {a: 1}}\n",
        }
        for expected, apps_yaml in cases.items():
            with self.subTest(expected):
                with self.assertRaisesRegex(gen.RegistryError, expected):
                    self.load(apps_yaml)


class TestImageConfig(unittest.TestCase):
    def load(self, apps_yaml: str):
        return gen.load_registry(registry(BASE + textwrap.indent(textwrap.dedent(apps_yaml), "  ")), TOOLS)

    def test_image_defaults_and_render(self):
        app = self.load("- name: dev-01\n  image: {dockerfile: docker/Dockerfile}\n")[0]
        self.assertEqual(app.image, {"name": "dev-01", "dockerfile": "docker/Dockerfile", "context": ".",
                                     "tools": ["trivy-image"], "modes": ["ci", "full"]})
        ci = yaml.safe_load(gen.render(app, "ci"))
        pr = yaml.safe_load(gen.render(app, "pr"))
        self.assertEqual(ci["extends"]["template"], "../../templates/secure-build.yml")
        self.assertEqual(ci["extends"]["parameters"]["imageTools"], ["trivy-image"])
        self.assertEqual(ci["extends"]["parameters"]["image"]["dockerfile"], "docker/Dockerfile")
        self.assertEqual(pr["extends"]["template"], "../../templates/security-scan.yml")
        self.assertNotIn("image", pr["extends"]["parameters"])

    def test_image_in_pr_when_requested(self):
        app = self.load("- name: dev-01\n  image: {modes: [pr, ci]}\n")[0]
        self.assertEqual(yaml.safe_load(gen.render(app, "pr"))["extends"]["template"], "../../templates/secure-build.yml")
        self.assertEqual(yaml.safe_load(gen.render(app, "full"))["extends"]["template"], "../../templates/security-scan.yml")

    def test_image_errors(self):
        cases = {
            "without '..'": "- name: x\n  image: {dockerfile: ../Dockerfile}\n",
            "relative": "- name: x\n  image: {context: /etc}\n",
            "scans source code": "- name: x\n  image: {tools: [trivy]}\n",
            "scan images, not source": "- name: x\n  tools: [gitleaks, trivy-image]\n",
            "subset": "- name: x\n  image: {modes: [nightly]}\n",
            "unknown image key": "- name: x\n  image: {registry: acr}\n",
        }
        for expected, apps_yaml in cases.items():
            with self.subTest(expected):
                with self.assertRaisesRegex(gen.RegistryError, expected):
                    self.load(apps_yaml)


class TestRender(unittest.TestCase):
    def setUp(self):
        self.app = gen.load_registry(registry(BASE + "  - name: dev-02\n    ci_branches: [develop, main]\n"), TOOLS)[0]

    def test_ci_has_resource_trigger_pr_has_none(self):
        ci = yaml.safe_load(gen.render(self.app, "ci"))
        pr = yaml.safe_load(gen.render(self.app, "pr"))
        repo_ci = ci["resources"]["repositories"][0]
        self.assertEqual(repo_ci["repository"], "app")
        self.assertEqual(repo_ci["name"], "Proj/dev-02")
        self.assertEqual(repo_ci["trigger"]["branches"]["include"], ["develop", "main"])
        self.assertNotIn("trigger", pr["resources"]["repositories"][0])
        self.assertEqual(pr["trigger"], "none")
        self.assertEqual(pr["extends"]["template"], "../../templates/security-scan.yml")
        self.assertEqual(pr["extends"]["parameters"]["app"], {"name": "dev-02", "defaultBranch": "main"})

    def test_settings_are_strings(self):
        params = yaml.safe_load(gen.render(self.app, "pr"))["extends"]["parameters"]
        self.assertTrue(all(isinstance(v, str) for v in params["settings"].values()))

    def test_full_has_schedule_and_longer_timeout(self):
        full = yaml.safe_load(gen.render(self.app, "full"))
        self.assertEqual(len(full["schedules"][0]["cron"].split()), 5)
        self.assertTrue(full["schedules"][0]["always"])
        self.assertEqual(full["extends"]["parameters"]["timeoutInMinutes"], 60)


class TestRepository(unittest.TestCase):
    def run_gen(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "scripts" / "generate_pipelines.py"), *args],
                              capture_output=True, text=True)

    def test_committed_pipelines_are_in_sync_and_policies_valid(self):
        r = self.run_gen("--check")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_every_registry_app_tool_has_policy(self):
        apps = gen.load_registry(ROOT / "apps" / "registry.yaml", TOOLS)
        policy = gate.load_policy(ROOT / "policies" / "security-gates.yaml", known_tools=TOOLS)
        for app in apps:
            for tool in app.tools:
                self.assertIn(tool, policy.tools, f"{app.name}/{tool}")

    def test_describe(self):
        r = self.run_gen("--describe", "dev-01")
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["pipelines"]["pr"]["yaml"], "apps/dev-01/security-pr.yml")

    def test_onboarding_preview_prints_commands(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "onboard_azure.py"), "--org", "https://dev.azure.com/acme",
                            "--sec-project", "Security", "--app", "dev-02"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("az pipelines create --name sec-dev-02-pr", r.stdout)
        self.assertIn("--yml-path apps/dev-02/security-pr.yml", r.stdout)
        self.assertIn("az repos policy build create", r.stdout)
        self.assertIn("--build-definition-id '<sec-dev-02-pr-id>'", r.stdout)


class TestOnboardingProjects(unittest.TestCase):
    def onboard(self, sec_project, app_yaml):
        reg = registry(BASE + textwrap.indent(textwrap.dedent(app_yaml), "  "))
        return subprocess.run([sys.executable, str(ROOT / "scripts" / "onboard_azure.py"), "--org", "https://dev.azure.com/acme/",
                               "--sec-project", sec_project, "--app", "dev-02", "--registry", str(reg)],
                              capture_output=True, text=True)

    def test_same_project_uses_repo_name(self):
        r = self.onboard("Proj", "- name: dev-02\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--project Proj --repository sec-01 ", r.stdout)
        self.assertNotIn("Cross-project", r.stdout)

    def test_app_in_other_project_gets_pipelines_in_its_own_project(self):
        r = self.onboard("Security Team", "- name: dev-02\n  project: Shop\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        # pipelines + policy in the APP's project, YAML from sec-01 in the security project (by URL)
        self.assertIn("az pipelines create --name sec-dev-02-pr --folder-path '\\security\\dev-02' --project Shop "
                      "--repository https://dev.azure.com/acme/Security%20Team/_git/sec-01", r.stdout)
        self.assertIn("az repos policy build create --project Shop", r.stdout)
        self.assertIn("access to project 'Security Team'", r.stdout)

if __name__ == "__main__":
    unittest.main()
