"""Tests for scripts/generate_pipelines.py (registry -> generated pipelines)."""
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
version: 2
security:
  project: Sec
  repository: cicd-security
  envelope_ref: refs/tags/v2
defaults:
  project: Proj
  ci_branches: [dev, main]
  settings:
    DIFF_AWARE: true
    SEMGREP_RULESETS: [p/python]
apps:
"""


def load(apps_yaml: str, base: str = BASE) -> gen.Registry:
    return gen.load_registry(registry(base + textwrap.indent(textwrap.dedent(apps_yaml), "  ")), TOOLS)


class TestRegistry(unittest.TestCase):
    def test_defaults_and_overrides(self):
        reg = load(
            """
            - name: dev-02
            - name: dev-03
              repository: payments-api
              project: Other
              pipeline: managed
              ci_branches: [develop]
              extra_tools: [checkov]
              settings: {SEMGREP_RULESETS: [p/python, p/django]}
            """
        )
        a, b = reg.apps
        self.assertEqual((a.repo_path, a.tools, a.pipeline), ("Proj/dev-02", ["gitleaks", "semgrep", "trivy"], "envelope"))
        self.assertEqual(a.modes, ("pr", "full"))
        self.assertEqual(a.image, {"required": False, "tools": ["trivy-image"]})
        self.assertEqual(b.repo_path, "Other/payments-api")
        self.assertEqual(b.modes, ("pr", "ci", "full"))
        self.assertEqual(b.tools, ["gitleaks", "semgrep", "trivy", "checkov"])
        self.assertEqual(b.settings, {"DIFF_AWARE": "true", "SEMGREP_RULESETS": "p/python p/django"})
        self.assertEqual(reg.security.envelope_ref, "refs/tags/v2")

    def test_hashed_cron_minute_is_stable_and_spread(self):
        apps = load("- name: a1\n- name: a2\n- name: a3\n- name: a4\n").apps
        minutes = {a.full_scan_cron.split()[0] for a in apps}
        self.assertGreater(len(minutes), 1)
        self.assertEqual(apps[0].full_scan_cron, load("- name: a1\n").apps[0].full_scan_cron)

    def test_errors(self):
        cases = {
            "unknown tool": "- name: x\n  tools: [gitleaks, nosuch]\n",
            "duplicate app name": "- name: x\n- name: x\n",
            "must match": "- name: Bad_Name\n",
            "UPPER_SNAKE_CASE": "- name: x\n  settings: {lowercase: 1}\n",
            "reserved": "- name: x\n  settings: {SCAN_MODE: full}\n",
            "not read by any tool": "- name: x\n  settings: {SEMGREP_RULSETS: p/python}\n",
            "unknown key": "- name: x\n  tool: [gitleaks]\n",
            "ci_branches": "- name: x\n  ci_branches: []\n",
            "scalar or a list": "- name: x\n  settings: {SEMGREP_RULESETS: {a: 1}}\n",
            "pipeline must be one of": "- name: x\n  pipeline: custom\n",
        }
        for expected, apps_yaml in cases.items():
            with self.subTest(expected):
                with self.assertRaisesRegex(gen.RegistryError, expected):
                    load(apps_yaml)

    def test_security_block_errors(self):
        bad_ref = BASE.replace("refs/tags/v2", "main")
        with self.assertRaisesRegex(gen.RegistryError, "envelope_ref"):
            load("- name: x\n", bad_ref)
        with self.assertRaisesRegex(gen.RegistryError, "version"):
            load("- name: x\n", BASE.replace("version: 2", "version: 1"))

    def test_image_config(self):
        app = load("- name: dev-01\n  image: {required: true}\n").apps[0]
        self.assertEqual(app.image, {"required": True, "tools": ["trivy-image"]})
        self.assertEqual(app.all_tools, ["gitleaks", "semgrep", "trivy", "trivy-image"])
        cases = {
            "scans source code": "- name: x\n  image: {tools: [trivy]}\n",
            "scan images, not source": "- name: x\n  tools: [gitleaks, trivy-image]\n",
            "unknown key": "- name: x\n  image: {dockerfile: Dockerfile}\n",
        }
        for expected, apps_yaml in cases.items():
            with self.subTest(expected):
                with self.assertRaisesRegex(gen.RegistryError, expected):
                    load(apps_yaml)


class TestRender(unittest.TestCase):
    def setUp(self):
        reg = load("- name: dev-02\n  ci_branches: [develop, main]\n  pipeline: managed\n"
                   "- name: dev-05\n  project: Shop\n  image: {required: true}\n")
        self.security = reg.security
        self.managed, self.envelope = reg.apps

    def test_ci_has_resource_trigger_pr_has_none(self):
        ci = yaml.safe_load(gen.render(self.managed, "ci"))
        pr = yaml.safe_load(gen.render(self.managed, "pr"))
        repo_ci = ci["resources"]["repositories"][0]
        self.assertEqual(repo_ci["repository"], "app")
        self.assertEqual(repo_ci["name"], "Proj/dev-02")
        self.assertEqual(repo_ci["trigger"]["branches"]["include"], ["develop", "main"])
        self.assertNotIn("trigger", pr["resources"]["repositories"][0])
        self.assertEqual(pr["trigger"], "none")
        self.assertEqual(pr["extends"]["template"], "../../templates/security-scan.yml")
        self.assertEqual(pr["extends"]["parameters"]["appName"], "dev-02")

    def test_tools_and_settings_are_not_baked_into_pipelines(self):
        # resolved at runtime from the registry (scripts/resolve_app.py)
        params = yaml.safe_load(gen.render(self.managed, "pr"))["extends"]["parameters"]
        self.assertEqual(set(params), {"mode", "appName", "pool", "timeoutInMinutes"})

    def test_full_has_schedule_and_longer_timeout(self):
        full = yaml.safe_load(gen.render(self.managed, "full"))
        self.assertEqual(len(full["schedules"][0]["cron"].split()), 5)
        self.assertTrue(full["schedules"][0]["always"])
        self.assertEqual(full["extends"]["parameters"]["timeoutInMinutes"], 60)

    def test_stub_extends_the_pinned_envelope(self):
        stub = yaml.safe_load(gen.render_stub(self.envelope, self.security))
        repo = stub["resources"]["repositories"][0]
        self.assertEqual((repo["repository"], repo["name"], repo["ref"]), ("security", "Sec/cicd-security", "refs/tags/v2"))
        self.assertEqual(stub["extends"]["template"], "templates/envelope.yml@security")
        params = stub["extends"]["parameters"]
        self.assertEqual(params["appName"], "dev-05")
        self.assertEqual(params["imageArtifact"], "image")       # image.required -> artifact expected
        self.assertEqual(params["buildStages"][0]["stage"], "build")

    def test_generated_files_by_pipeline_type(self):
        reg = gen.Registry(self.security, [self.managed, self.envelope])
        files = {p.as_posix() for p in gen.generated_files(reg, gen.tool_targets(ROOT / "tools"))}
        self.assertIn("apps/dev-02/security-ci.yml", files)
        self.assertNotIn("apps/dev-02/app-pipeline.yml", files)
        self.assertIn("apps/dev-05/app-pipeline.yml", files)
        self.assertNotIn("apps/dev-05/security-ci.yml", files)

    def test_tool_steps_are_guarded_by_runtime_tool_list(self):
        steps = yaml.safe_load(gen.render_tool_steps("source", gen.tool_targets(ROOT / "tools")))["steps"]
        names = [s["displayName"] for s in steps]
        self.assertIn("Scan: gitleaks", names)
        self.assertNotIn("Scan: trivy-image", names)
        trivy = next(s for s in steps if s["displayName"] == "Scan: trivy")
        self.assertIn("contains(variables['SCAN_TOOLS_PADDED'], ' trivy ')", trivy["condition"])


class TestRepository(unittest.TestCase):
    def run_gen(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "scripts" / "generate_pipelines.py"), *args],
                              capture_output=True, text=True)

    def test_committed_pipelines_are_in_sync_and_policies_valid(self):
        r = self.run_gen("--check")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_every_registry_app_tool_has_policy(self):
        reg = gen.load_registry(ROOT / "apps" / "registry.yaml", TOOLS)
        policy = gate.load_policy(ROOT / "policies" / "security-gates.yaml", known_tools=TOOLS)
        for app in reg.apps:
            for tool in app.all_tools:
                self.assertIn(tool, policy.tools, f"{app.name}/{tool}")

    def test_set_pool_moves_every_security_job_and_round_trips(self):
        import shutil
        with tempfile.TemporaryDirectory() as d:
            copy = Path(d) / "repo"
            shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "__pycache__"))
            gen_py = str(copy / "scripts" / "generate_pipelines.py")
            r = subprocess.run([sys.executable, gen_py, "--set-pool", "pool-under-test", "--pool-demand",
                                "Agent.Name -equals agent-under-test"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(subprocess.run([sys.executable, gen_py, "--check"], capture_output=True).returncode, 0)
            want = {"name": "pool-under-test", "demands": ["Agent.Name -equals agent-under-test"]}
            self.assertEqual(yaml.safe_load((copy / "pipelines" / "selftest.yml").read_text())["pool"], want)
            self.assertEqual(yaml.safe_load((copy / "apps" / "registry.yaml").read_text())["defaults"]["pool"], want)
            first_app = sorted((copy / "apps").glob("*/security-pr.yml"))[0]
            self.assertEqual(yaml.safe_load(first_app.read_text())["extends"]["parameters"]["pool"], want)
            # back to this repository's own pool (whatever it is) -> files identical again
            original = gen.load_registry(ROOT / "apps" / "registry.yaml", TOOLS).default_pool
            back = [f"vmImage:{original['vmImage']}"] if "vmImage" in original else [original["name"]]
            for demand in original.get("demands") or []:
                back += ["--pool-demand", demand]
            subprocess.run([sys.executable, gen_py, "--set-pool", *back], capture_output=True, check=True)
            for rel in ("modules/source-scan-job.yml", "apps/registry.yaml", "pipelines/selftest.yml"):
                self.assertEqual((copy / rel).read_text(), (ROOT / rel).read_text(), rel)

    def test_check_detects_a_pool_copy_that_differs(self):
        reg = gen.load_registry(ROOT / "apps" / "registry.yaml", TOOLS)
        self.assertEqual(gen.check_pools(reg), [])
        reg.default_pool = {"name": "elsewhere"}
        errors = gen.check_pools(reg)
        self.assertTrue(any("modules/source-scan-job.yml" in e for e in errors))
        self.assertTrue(any("pipelines/selftest.yml" in e for e in errors))

    def test_describe(self):
        # works on any registry content (the quickstart rewrites it for the test organisation)
        reg = gen.load_registry(ROOT / "apps" / "registry.yaml", TOOLS)
        app = next((a for a in reg.apps if a.pipeline == "envelope"), reg.apps[0])
        r = self.run_gen("--describe", app.name)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["pipelines"]["pr"]["yaml"], f"apps/{app.name}/security-pr.yml")
        self.assertEqual("ci" in data["pipelines"], app.pipeline == "managed")
        if app.pipeline == "envelope":
            self.assertEqual(data["stub"], f"apps/{app.name}/app-pipeline.yml")
        self.assertEqual(data["security"]["repository"], reg.security.repository)


if __name__ == "__main__":
    unittest.main()
