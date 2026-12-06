"""Tests for scripts/resolve_app.py (runtime resolution from the registry)."""
from __future__ import annotations

import io
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import resolve_app as resolve  # noqa: E402

REGISTRY = """
version: 2
security: {project: Sec, envelope_ref: refs/tags/v2}
defaults:
  project: Proj
  settings:
    SEMGREP_RULESETS: [p/python]
    ALLOW_INLINE_SUPPRESSIONS: false
apps:
  - name: dev-01
    image: {required: true}
  - name: dev-02
    project: Shop
    extra_tools: [checkov]
    settings: {DIFF_AWARE: false}
"""


class ResolveTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.config = self.dir / "config"
        (self.config / "apps").mkdir(parents=True)
        shutil.copytree(ROOT / "policies", self.config / "policies")
        for f in (self.config / "policies" / "repos").glob("*.yaml"):
            f.unlink()
        self.registry = self.config / "apps" / "registry.yaml"
        self.registry.write_text(REGISTRY)
        self.switches = self.config / "policies" / "switches.yaml"
        self.switches.write_text("switches: []\n")
        self.env_file = self.dir / "vars.env"
        self.settings = self.dir / "settings.env"
        self.report_dir = self.dir / "reports"
        self._env = dict(os.environ)
        for k in ("TF_BUILD", "BUILD_REASON", "APP_URL", "CICD_CONFIG_DIR"):
            os.environ.pop(k, None)
        os.environ["REPORT_DIR"] = str(self.report_dir)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        self.tmp.cleanup()

    def run_resolve(self, app="dev-01", target="source", url="https://dev.azure.com/acme/Proj/_git/dev-01",
                    mode="auto", reason=""):
        if reason:
            os.environ["BUILD_REASON"] = reason
        argv = ["--app", app, "--target", target, "--mode", mode, "--config-dir", str(self.config),
                "--repo-url", url, "--settings-file", str(self.settings),
                "--env-file", str(self.env_file), "--today", "2026-12-05"]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = resolve.main(argv)
        self.stdout, self.stderr = out.getvalue(), err.getvalue()
        return code

    def vars(self):
        return dict(line.split("=", 1) for line in self.env_file.read_text().splitlines())

    def settings_values(self):
        out = {}
        for line in self.settings.read_text().splitlines():
            if line and not line.startswith("#"):
                k, v = line.split("=", 1)
                out[k] = shlex.split(v)[0] if v else ""
        return out


class TestResolve(ResolveTestCase):
    def test_source_target(self):
        self.assertEqual(self.run_resolve(), 0, self.stderr)
        v = self.vars()
        self.assertEqual(v["SCAN_TOOLS"], "gitleaks semgrep trivy")
        self.assertEqual(v["SCAN_TOOLS_PADDED"], " gitleaks semgrep trivy ")
        self.assertEqual((v["APP_NAME"], v["SCAN_MODE"], v["DEFAULT_BRANCH"]), ("dev-01", "ci", "main"))
        self.assertEqual(v["IMAGE_REQUIRED"], "true")
        self.assertTrue((self.report_dir / "resolved.json").exists())

    def test_image_target_and_pr_mode(self):
        self.assertEqual(self.run_resolve(target="image", reason="PullRequest"), 0, self.stderr)
        self.assertEqual(self.vars()["SCAN_TOOLS"], "trivy-image")
        self.assertEqual(self.vars()["SCAN_MODE"], "pr")

    def test_explicit_mode_wins(self):
        self.assertEqual(self.run_resolve(mode="full", reason="PullRequest"), 0)
        self.assertEqual(self.vars()["SCAN_MODE"], "full")

    def test_every_knob_is_written(self):
        self.assertEqual(self.run_resolve(app="dev-02", url="https://dev.azure.com/acme/Shop/_git/dev-02"), 0, self.stderr)
        s = self.settings_values()
        self.assertEqual(s["SEMGREP_RULESETS"], "p/python")
        self.assertEqual(s["DIFF_AWARE"], "false")
        self.assertEqual(s["ALLOW_INLINE_SUPPRESSIONS"], "false")
        # knobs not set in the registry are written EMPTY (= plugin default), so an
        # injected value is overwritten
        for knob in ("TRIVY_CACHE_DIR", "TRIVY_IMAGE_SCANNERS", "SBOM"):
            self.assertEqual(s[knob], "", knob)
        self.assertEqual(self.vars()["SCAN_TOOLS"], "gitleaks semgrep trivy checkov")

    def test_settings_file_overrides_injected_environment(self):
        self.run_resolve()
        r = subprocess.run(
            ["bash", "-c", f'source "{ROOT}/scripts/common.sh"; load_scan_settings; '
                           'echo "cache=${TRIVY_CACHE_DIR:-default} inline=${ALLOW_INLINE_SUPPRESSIONS}"'],
            env={**os.environ, "CICD_SETTINGS_FILE": str(self.settings),
                 "TRIVY_CACHE_DIR": "/home/vsts/work/1/s/app/fake-db", "ALLOW_INLINE_SUPPRESSIONS": "true"},
            capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "cache=default inline=false", r.stderr)

    def test_path_entries_inside_the_app_checkout_are_dropped(self):
        r = subprocess.run(["bash", "-c", f'source "{ROOT}/scripts/common.sh"; echo "$PATH"'],
                           env={**os.environ, "APP_DIR": "/agent/s/app",
                                "PATH": "/agent/s/app/bin:.:/agent/s/application:/usr/bin:/bin"},
                           capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "/agent/s/application:/usr/bin:/bin", r.stderr)

    def test_settings_file_mandatory_on_azure(self):
        r = subprocess.run(["bash", "-c", f'source "{ROOT}/scripts/common.sh"; load_scan_settings'],
                           env={**os.environ, "TF_BUILD": "True", "CICD_SETTINGS_FILE": ""},
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("CICD_SETTINGS_FILE", r.stdout)


def release_app():
    """(name, repo url) of an app of the registry shipped with this release (any content)."""
    import generate_pipelines as gen
    import security_gate as gate
    app = gen.load_registry(ROOT / "apps" / "registry.yaml", gate.discover_tools(ROOT / "tools")).apps[0]
    return app.name, f"https://dev.azure.com/acme/{app.project}/_git/{app.repository}"


class TestConfigSource(ResolveTestCase):
    def test_config_dir_is_exported_for_the_gate(self):
        self.assertEqual(self.run_resolve(), 0, self.stderr)
        self.assertEqual(self.vars()["CICD_CONFIG_DIR"], str(self.config))

    def test_newer_schema_falls_back_to_release_configuration(self):
        self.registry.write_text(REGISTRY.replace("version: 2", "version: 3"))
        name, url = release_app()                    # resolved against the release's own registry
        code = self.run_resolve(app=name, url=url)
        self.assertEqual(code, 0, self.stderr)
        self.assertIn("schema version 3", self.stderr)
        self.assertEqual(self.vars()["CICD_CONFIG_DIR"], str(ROOT))

    def test_missing_config_falls_back(self):
        shutil.rmtree(self.config)
        name, url = release_app()
        self.assertEqual(self.run_resolve(app=name, url=url), 0, self.stderr)
        self.assertIn("no configuration", self.stderr)

    def test_invalid_config_fails_closed(self):
        self.registry.write_text(REGISTRY.replace("extra_tools: [checkov]", "extra_tools: [nosuch]"))
        self.assertEqual(self.run_resolve(), 2)
        self.assertIn("unknown tool", self.stderr)


class TestIdentity(ResolveTestCase):
    def test_unregistered_app(self):
        self.assertEqual(self.run_resolve(app="dev-09"), 2)
        self.assertIn("not registered", self.stderr)

    def test_app_cannot_claim_another_apps_name(self):
        # dev-02's pipeline passing appName dev-01 (e.g. to get a weaker policy)
        self.assertEqual(self.run_resolve(app="dev-01", url="https://dev.azure.com/acme/Shop/_git/dev-02"), 2)
        self.assertIn("registered for", self.stderr)

    def test_same_repo_name_in_another_project_is_rejected(self):
        self.assertEqual(self.run_resolve(url="https://dev.azure.com/acme/Other/_git/dev-01"), 2)

    def test_url_forms(self):
        for url in ("https://acme@dev.azure.com/acme/Proj/_git/dev-01",
                    "https://acme.visualstudio.com/DefaultCollection/Proj/_git/dev-01/",
                    "https://dev.azure.com/acme/Proj/_git/dev-01.git"):
            with self.subTest(url):
                self.assertEqual(self.run_resolve(url=url), 0, self.stderr)
        self.assertEqual(resolve.repo_id_from_url("https://dev.azure.com/a/My%20Proj/_git/My%20Repo"), "my proj/my repo")

    def test_missing_url_fails(self):
        self.assertEqual(self.run_resolve(url="$(Build.Repository.Uri)"), 2)
        self.assertIn("APP_URL is empty", self.stderr)


class TestSwitches(ResolveTestCase):
    def test_switched_off_tool_is_not_run(self):
        self.switches.write_text(textwrap.dedent("""
            switches:
              - app: dev-01
                tool: semgrep
                action: off
                reason: broken image
                approved_by: lead@example.com
                expires: 2026-12-10
        """))
        self.assertEqual(self.run_resolve(), 0, self.stderr)
        self.assertEqual(self.vars()["SCAN_TOOLS"], "gitleaks trivy")
        self.assertIn("semgrep switched off", self.stderr + self.stdout)

    def test_rule_switch_does_not_remove_tool(self):
        self.switches.write_text(textwrap.dedent("""
            switches:
              - {tool: semgrep, rule: some.rule, action: "off", reason: r, approved_by: a, expires: 2026-12-10}
        """))
        self.assertEqual(self.run_resolve(), 0, self.stderr)
        self.assertIn("semgrep", self.vars()["SCAN_TOOLS"])

    def test_invalid_switches_fail(self):
        self.switches.write_text("switches:\n  - {app: dev-07, action: audit, reason: r, approved_by: a, expires: 2026-12-10}\n")
        self.assertEqual(self.run_resolve(), 2)
        self.assertIn("unknown app", self.stderr)


SHELL = sys.platform != "win32" and shutil.which("bash") and shutil.which("git")


@unittest.skipUnless(SHELL, "needs bash + git (runs in the selftest pipeline)")
class TestLoadConfig(unittest.TestCase):
    """scripts/load-config.sh: configuration from the default branch, code from the pinned tag."""

    def git(self, cwd, *args):
        env = {**os.environ, "GIT_AUTHOR_NAME": "s", "GIT_AUTHOR_EMAIL": "s@x", "GIT_COMMITTER_NAME": "s",
               "GIT_COMMITTER_EMAIL": "s@x", "GIT_CONFIG_NOSYSTEM": "1"}
        return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        origin = base / "cicd-security.git"
        self.git(base, "init", "--quiet", "--bare", "-b", "main", str(origin))
        work = base / "work"
        self.git(base, "clone", "--quiet", str(origin), str(work))
        self.git(work, "checkout", "--quiet", "-b", "main")
        (work / "apps").mkdir()
        (work / "policies").mkdir()
        (work / "apps" / "registry.yaml").write_text("version: 2\n# v2 release\n")
        (work / "policies" / "switches.yaml").write_text("switches: []\n")
        self.git(work, "add", ".")
        self.git(work, "commit", "--quiet", "-m", "release")
        self.git(work, "tag", "v2")
        (work / "policies" / "switches.yaml").write_text("switches: [] # incident switch added on main\n")
        self.git(work, "commit", "--quiet", "-am", "switch")
        self.git(work, "push", "--quiet", "origin", "main", "v2")
        # like `checkout: security` of an app pinned to refs/tags/v2 (fetchDepth 1)
        self.sec = base / "s" / "sec"
        self.git(base, "clone", "--quiet", "--depth", "1", "--branch", "v2", f"file://{origin}", str(self.sec))
        self.config = base / "cicd-config"

    def tearDown(self):
        self.tmp.cleanup()

    def load(self, **env):
        shutil.copy(ROOT / "scripts" / "load-config.sh", self.sec / "load-config.sh")
        shutil.copy(ROOT / "scripts" / "common.sh", self.sec / "common.sh")
        full = {k: v for k, v in os.environ.items() if k != "TF_BUILD"}
        full.update(SEC_DIR=str(self.sec), CICD_CONFIG_DIR=str(self.config), **env)
        return subprocess.run(["bash", str(self.sec / "load-config.sh")], env=full, capture_output=True, text=True)

    def test_configuration_comes_from_main(self):
        r = self.load()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("incident switch added on main", (self.config / "policies" / "switches.yaml").read_text())
        self.assertIn("v2 release", (self.config / "apps" / "registry.yaml").read_text())
        self.assertIn("configuration: refs/heads/main", r.stdout)

    def test_unreachable_branch_leaves_release_configuration(self):
        r = self.load(CICD_CONFIG_REF="refs/heads/does-not-exist")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("using the configuration of the pinned release", r.stderr)
        self.assertFalse((self.config / "apps" / "registry.yaml").exists())   # resolve_app.py falls back

    def test_only_branch_refs(self):
        r = self.load(CICD_CONFIG_REF="refs/tags/v2")
        self.assertNotEqual(r.returncode, 0)


@unittest.skipUnless(SHELL, "needs bash")
class TestSetupPython(unittest.TestCase):
    def test_creates_a_venv_and_puts_it_on_path(self):
        with tempfile.TemporaryDirectory() as d:
            sec = Path(d) / "sec"
            (sec / "scripts").mkdir(parents=True)
            for f in ("setup-python.sh", "common.sh"):
                shutil.copy(ROOT / "scripts" / f, sec / "scripts" / f)
            (sec / "scripts" / "requirements.txt").write_text("")      # offline: nothing to install
            tmp = Path(d) / "agent-tmp"
            tmp.mkdir()
            env = {**os.environ, "SEC_DIR": str(sec), "AGENT_TEMPDIRECTORY": str(tmp), "TF_BUILD": "True",
                   "AGENT_TOOLSDIRECTORY": str(Path(d) / "no-tool-cache")}
            r = subprocess.run(["bash", str(sec / "scripts" / "setup-python.sh")], env=env,
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn(f"##vso[task.prependpath]{tmp}/cicd-venv/bin", r.stdout)
            self.assertTrue((tmp / "cicd-venv" / "bin" / "python").exists())


    def test_explains_why_no_python_is_usable(self):
        # Ubuntu's python3 without the python3-venv package has no ensurepip
        with tempfile.TemporaryDirectory() as d:
            sec, fake, minbin = Path(d) / "sec", Path(d) / "fake", Path(d) / "bin"
            (sec / "scripts").mkdir(parents=True)
            for f in ("setup-python.sh", "common.sh"):
                shutil.copy(ROOT / "scripts" / f, sec / "scripts" / f)
            (sec / "scripts" / "requirements.txt").write_text("")
            fake.mkdir()
            (fake / "python3").write_text("#!/bin/bash\ncat >/dev/null\necho \"3.12, No module named 'ensurepip'\"\n")
            (fake / "python3").chmod(0o755)
            minbin.mkdir()
            for tool in ("dirname", "cat", "rm", "mkdir", "tr"):
                os.symlink(shutil.which(tool), minbin / tool)
            bash = shutil.which("bash")
            r = subprocess.run([bash, str(sec / "scripts" / "setup-python.sh")], capture_output=True, text=True,
                               env={"PATH": f"{fake}:{minbin}", "SEC_DIR": str(sec), "AGENT_TEMPDIRECTORY": d,
                                    "TF_BUILD": "True", "HOME": d})
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("python3 (3.12, No module named 'ensurepip')", r.stdout)
            self.assertIn("sudo apt install python3-venv", r.stdout)


class TestRepositoryRegistry(unittest.TestCase):
    @mock.patch.dict(os.environ, {})
    def test_every_registered_app_resolves(self):
        import generate_pipelines as gen
        import security_gate as gate
        reg = gen.load_registry(ROOT / "apps" / "registry.yaml", gate.discover_tools(ROOT / "tools"))
        with tempfile.TemporaryDirectory() as d:
            for app in reg.apps:
                url = f"https://dev.azure.com/acme/{app.project}/_git/{app.repository}"
                for target in ("source", "image"):
                    with self.subTest(app=app.name, target=target), redirect_stdout(io.StringIO()):
                        code = resolve.main(["--app", app.name, "--target", target, "--repo-url", url,
                                             "--config-dir", str(ROOT), "--settings-file", f"{d}/s.env"])
                        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
