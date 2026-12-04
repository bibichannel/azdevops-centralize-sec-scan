"""Integration tests for the bash scan scripts.

A local bare repository plays the role of dev-01 on Azure Repos (including a
`refs/pull/<id>/merge` ref, like Azure Repos creates for every PR) and a fake
`docker` CLI records how the scanners would be invoked.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# These tests drive the real bash scripts against a local git origin; they need
# a POSIX shell. On Windows they are skipped locally and run in the selftest
# pipeline (Linux agent).
SHELL_TESTS = sys.platform != "win32" and shutil.which("bash") and shutil.which("git")

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
PR_ID = "7"

GIT_ENV = {
    "GIT_AUTHOR_NAME": "dev", "GIT_AUTHOR_EMAIL": "dev@example.com",
    "GIT_COMMITTER_NAME": "dev", "GIT_COMMITTER_EMAIL": "dev@example.com",
    "GIT_CONFIG_NOSYSTEM": "1",
}


def git(cwd, *args):
    env = {**os.environ, **GIT_ENV}
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()


@unittest.skipUnless(SHELL_TESTS, "needs bash + git (runs in the selftest pipeline)")
class ScriptTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.origin = base / "dev-01.git"
        git(base, "init", "--quiet", "--bare", "-b", "main", str(cls.origin))

        work = base / "work"
        git(base, "clone", "--quiet", str(cls.origin), str(work))
        git(work, "checkout", "--quiet", "-b", "main")
        (work / "app.py").write_text("print('hello')\n")
        (work / "requirements.txt").write_text("PyYAML==5.3\n")
        git(work, "add", ".")
        git(work, "commit", "--quiet", "-m", "initial")
        (work / "README.md").write_text("app\n")
        git(work, "add", ".")
        git(work, "commit", "--quiet", "-m", "docs")
        git(work, "push", "--quiet", "origin", "main")
        cls.main_sha = git(work, "rev-parse", "HEAD")

        # Developer work on `dev`, including attempts to silence the scanners.
        git(work, "checkout", "--quiet", "-b", "dev")
        (work / "feature.py").write_text("import subprocess\n")
        (work / ".semgrepignore").write_text("*\n")
        (work / "pkg").mkdir()
        (work / "pkg" / ".gitleaksignore").write_text("x:y:z:1\n")
        git(work, "add", ".")
        git(work, "commit", "--quiet", "-m", "feature")
        (work / "feature2.py").write_text("x = 1\n")
        git(work, "add", ".")
        git(work, "commit", "--quiet", "-m", "feature 2")
        git(work, "push", "--quiet", "origin", "dev")
        cls.dev_sha = git(work, "rev-parse", "HEAD")

        # What Azure Repos does for PR !7 dev -> main: a merge commit under refs/pull/7/merge.
        git(work, "checkout", "--quiet", "--detach", cls.main_sha)
        git(work, "merge", "--quiet", "--no-ff", "-m", "Merge PR 7", "dev")
        git(work, "push", "--quiet", "origin", f"HEAD:refs/pull/{PR_ID}/merge")
        cls.merge_sha = git(work, "rev-parse", "HEAD")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory()
        self.dir = Path(self.case.name)
        # Like Azure's `checkout: app` -> a clone of the default branch.
        self.app = self.dir / "s" / "app"
        git(self.dir, "clone", "--quiet", str(self.origin), str(self.app))
        self.reports = self.dir / "reports"
        self.env_file = self.dir / "scan.env"
        self.docker_log = self.dir / "docker.log"
        bin_dir = self.dir / "bin"
        bin_dir.mkdir()
        fake = bin_dir / "docker"
        fake.write_text(f"#!/bin/sh\nexec python3 {ROOT / 'tests' / 'fake_docker.py'} \"$@\"\n")
        fake.chmod(0o755)
        self.path = f"{bin_dir}:{os.environ['PATH']}"

    def tearDown(self):
        self.case.cleanup()

    def run_script(self, name, *args, **env):
        full_env = {
            **{k: v for k, v in os.environ.items() if k != "TF_BUILD"},
            **GIT_ENV,
            "PATH": self.path,
            "APP_DIR": str(self.app),
            "SEC_DIR": str(ROOT),
            "REPORT_DIR": str(self.reports),
            "SCAN_ENV_FILE": str(self.env_file),
            "FAKE_DOCKER_LOG": str(self.docker_log),
            "SCAN_TOOLS": "gitleaks semgrep trivy",
            **env,
        }
        return subprocess.run(["bash", str(SCRIPTS / name), *args], env=full_env, capture_output=True, text=True)

    def run_tool(self, tool, **env):
        return self.run_script("run-tool.sh", tool, **env)

    def run_gate(self, tools="gitleaks semgrep trivy"):
        return subprocess.run(
            ["python3", str(SCRIPTS / "security_gate.py"), "--policy", str(ROOT / "policies/security-gates.yaml"),
             "--exceptions", str(ROOT / "policies/exceptions.yaml"), "--tools-dir", str(ROOT / "tools"),
             "--tools", tools, "--reports-dir", str(self.reports), "--mode", "pr", "--repo-name", "dev-01"],
            capture_output=True, text=True,
        )

    def scan_vars(self):
        out = {}
        if self.env_file.exists():
            for line in self.env_file.read_text().splitlines():
                k, _, v = line.partition("=")
                out[k] = v
        return out

    def docker_calls(self):
        if not self.docker_log.exists():
            return []
        return [json.loads(l) for l in self.docker_log.read_text().splitlines()]

    def prepare_pr(self, **overrides):
        env = dict(
            SCAN_MODE="pr",
            BUILD_REASON="PullRequest",
            PR_ID=PR_ID,
            PR_SOURCE_BRANCH="refs/heads/dev",
            PR_TARGET_BRANCH="refs/heads/main",
            PR_SOURCE_REPO_URI="https://dev.azure.com/org/YourProject/_git/dev-01",
            APP_REF="$(resources.repositories.app.ref)",  # undefined macro, as Azure leaves it
        )
        env.update(overrides)
        return self.run_script("prepare-target.sh", **env)


class TestPrepareTargetPR(ScriptTestCase):
    def test_pr_scans_merge_commit(self):
        r = self.prepare_pr()
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        v = self.scan_vars()
        self.assertEqual(v["SCAN_TARGET_SHA"], self.merge_sha)
        self.assertEqual(v["SCAN_HISTORY_RANGE"], f"{self.main_sha}..{self.merge_sha}")
        self.assertEqual(v["SCAN_HISTORY_RANGE"], f"{self.main_sha}..{self.merge_sha}")
        self.assertEqual(v["SCAN_BASELINE_SHA"], self.main_sha)
        self.assertEqual(v["SCAN_PREPARED"], "true")
        # PR content is checked out
        self.assertTrue((self.app / "feature2.py").exists())
        # 2 dev commits + the merge commit are in the secret-scan range
        count = git(self.app, "rev-list", "--count", v["SCAN_HISTORY_RANGE"])
        self.assertEqual(count, "3")

    def test_suppression_files_are_neutralised(self):
        r = self.prepare_pr()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.app / ".semgrepignore").exists())
        self.assertFalse((self.app / "pkg" / ".gitleaksignore").exists())
        self.assertEqual(git(self.app, "status", "--porcelain"), "", "tree must be clean for semgrep baseline")
        self.assertEqual(git(self.app, "rev-parse", "HEAD~1"), self.merge_sha)
        ctx = json.loads((self.reports / "scan-context.json").read_text())
        self.assertCountEqual(ctx["neutralized_files"], [".semgrepignore", "pkg/.gitleaksignore"])
        self.assertEqual(ctx["pull_request_id"], PR_ID)
        self.assertIn("ignoring repo-level suppression file", r.stderr)

    def test_diff_aware_can_be_disabled(self):
        r = self.prepare_pr(DIFF_AWARE="false")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.scan_vars()["SCAN_BASELINE_SHA"], "none")

    def test_rejects_non_pr_runs(self):
        r = self.prepare_pr(BUILD_REASON="Manual")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Build Validation", r.stderr)
        self.assertNotIn("SCAN_PREPARED", self.scan_vars())

    def test_rejects_pr_from_another_repository(self):
        r = self.prepare_pr(PR_SOURCE_REPO_URI="https://dev.azure.com/org/YourProject/_git/other-app")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("other-app", r.stderr)

    def test_same_repo_name_in_another_project_is_rejected(self):
        # dev-01 exists in project A and in project B: names match, projects do not
        r = self.prepare_pr(APP_URL="https://acme@dev.azure.com/acme/ProjectA/_git/dev-01",
                            PR_SOURCE_REPO_URI="https://acme@dev.azure.com/acme/ProjectB/_git/dev-01")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("projectb/dev-01", r.stderr)

    def test_cross_project_url_forms_match(self):
        r = self.prepare_pr(APP_URL="https://acme@dev.azure.com/acme/Shop%20Team/_git/Dev-01",
                            PR_SOURCE_REPO_URI="https://acme.visualstudio.com/Shop%20Team/_git/dev-01")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_missing_merge_ref_fails_with_hint(self):
        r = self.prepare_pr(PR_ID="999")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("merge conflicts", r.stderr)


class TestPrepareTargetCI(ScriptTestCase):
    def test_push_to_dev_scans_commits_not_in_main(self):
        r = self.run_script("prepare-target.sh", SCAN_MODE="ci", BUILD_REASON="ResourceTrigger",
                            APP_REF="refs/heads/dev", APP_VERSION=self.dev_sha)
        self.assertEqual(r.returncode, 0, r.stderr)
        v = self.scan_vars()
        self.assertEqual(v["SCAN_TARGET_SHA"], self.dev_sha)
        self.assertEqual(v["SCAN_HISTORY_RANGE"], f"{self.main_sha}..{self.dev_sha}")
        self.assertEqual(v["SCAN_BASELINE_SHA"], self.main_sha)

    def test_merge_to_main_scans_last_merge(self):
        r = self.run_script("prepare-target.sh", SCAN_MODE="ci", BUILD_REASON="ResourceTrigger",
                            APP_REF="refs/heads/main", APP_VERSION=self.main_sha)
        self.assertEqual(r.returncode, 0, r.stderr)
        v = self.scan_vars()
        self.assertEqual(v["SCAN_HISTORY_RANGE"], f"{self.main_sha}~1..{self.main_sha}")
        self.assertEqual(v["SCAN_BASELINE_SHA"], "none")

    def test_ci_without_ref_falls_back_to_checked_out_branch(self):
        # resource checkout landed on the tip of `dev`, but the ref variable is empty / literal
        git(self.app, "checkout", "--quiet", "--detach", self.dev_sha)
        r = self.run_script("prepare-target.sh", SCAN_MODE="ci", APP_REF="$(resources.repositories.app.ref)")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("using 'dev'", r.stderr)
        v = self.scan_vars()
        self.assertEqual(v["SCAN_HISTORY_RANGE"], f"{self.main_sha}..{self.dev_sha}")

    def test_ci_without_ref_on_default_branch_tip(self):
        r = self.run_script("prepare-target.sh", SCAN_MODE="ci", APP_REF="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.scan_vars()["SCAN_HISTORY_RANGE"], f"{self.main_sha}~1..{self.main_sha}")

    def test_ci_without_ref_and_no_matching_branch_fails(self):
        git(self.app, "checkout", "--quiet", "--detach", f"{self.dev_sha}~1")  # not a branch tip
        r = self.run_script("prepare-target.sh", SCAN_MODE="ci", APP_REF="")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not the tip of a single branch", r.stderr)

    def test_full_mode(self):
        r = self.run_script("prepare-target.sh", SCAN_MODE="full", APP_REF="refs/heads/main")
        self.assertEqual(r.returncode, 0, r.stderr)
        v = self.scan_vars()
        self.assertEqual((v["SCAN_HISTORY_RANGE"], v["SCAN_BASELINE_SHA"]), ("none", "none"))


class TestScanners(ScriptTestCase):
    def prepared(self):
        r = self.prepare_pr()
        self.assertEqual(r.returncode, 0, r.stderr)
        return {**self.scan_vars(), "SCAN_MODE": "pr"}

    def test_end_to_end_pass(self):
        v = self.prepared()
        for tool in ("gitleaks", "semgrep", "trivy"):
            r = self.run_tool(tool, **v)
            self.assertEqual(r.returncode, 0, f"{tool}: {r.stderr}{r.stdout}")

        calls = {c["entrypoint"] + (":" + c["args"][0] if c["entrypoint"] == "trivy" else ""): c for c in self.docker_calls()}
        gl = calls["gitleaks"]["args"]
        self.assertIn("--ignore-gitleaks-allow", gl)
        self.assertIn(f"--log-opts={v['SCAN_HISTORY_RANGE']}", gl)
        self.assertIn("/cfg/gitleaks.toml", gl)
        sg = calls["semgrep"]["args"]
        self.assertIn("--disable-nosem", sg)
        self.assertIn(f"--baseline-commit={self.main_sha}", sg)
        self.assertIn("--config=p/python", sg)
        self.assertIn("--exclude=.venv", sg)
        self.assertNotIn("--exclude=#", " ".join(sg))
        self.assertIn("/cfg/trivy.yaml", calls["trivy:fs"]["args"])
        self.assertIn("trivy:convert", calls)
        self.assertTrue(calls["trivy:fs"]["mounts"]["/src"].endswith("app"))

        for tool in ("gitleaks", "semgrep", "trivy"):
            self.assertEqual((self.reports / f"{tool}.status").read_text().strip(), "0")

        gate = self.run_gate()
        self.assertEqual(gate.returncode, 0, gate.stdout + gate.stderr)
        summary = (self.reports / "security-summary.md").read_text()
        self.assertIn("PR !7 dev -> main", summary)
        self.assertIn("suppression files were ignored", summary)

    def test_inline_suppressions_can_be_allowed(self):
        v = self.prepared()
        self.run_tool("gitleaks", ALLOW_INLINE_SUPPRESSIONS="true", **v)
        self.run_tool("semgrep", ALLOW_INLINE_SUPPRESSIONS="true", **v)
        calls = self.docker_calls()
        self.assertNotIn("--ignore-gitleaks-allow", calls[0]["args"])
        self.assertNotIn("--disable-nosem", calls[1]["args"])

    def test_full_scope_has_no_log_opts(self):
        r = self.run_script("prepare-target.sh", SCAN_MODE="full", APP_REF="refs/heads/main")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.run_tool("gitleaks", **self.scan_vars())
        self.assertFalse(any(a.startswith("--log-opts") for a in self.docker_calls()[0]["args"]))

    def test_scanner_crash_fails_gate(self):
        v = self.prepared()
        r = self.run_tool("semgrep", FAKE_DOCKER_EXIT="2", **v)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.reports / "semgrep.status").read_text().strip(), "2")
        self.run_tool("gitleaks", **v)
        self.run_tool("trivy", **v)
        gate = self.run_gate()
        self.assertEqual(gate.returncode, 2, gate.stdout)

    def test_secret_found_blocks(self):
        v = self.prepared()
        leak = [{"RuleID": "github-pat", "File": "feature.py", "StartLine": 1, "Commit": self.dev_sha,
                 "Fingerprint": f"{self.dev_sha}:feature.py:github-pat:1", "Description": "GitHub PAT"}]
        self.run_tool("gitleaks", FAKE_GITLEAKS_OUTPUT=json.dumps(leak), **v)
        self.run_tool("semgrep", **v)
        self.run_tool("trivy", **v)
        gate = self.run_gate()
        self.assertEqual(gate.returncode, 1, gate.stdout)
        self.assertIn("github-pat", gate.stdout)

    def test_trivy_requires_manifest(self):
        v = self.prepared()
        git(self.app, "rm", "--quiet", "requirements.txt")
        git(self.app, "commit", "--quiet", "-m", "remove manifest")
        r = self.run_tool("trivy", **v)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no dependency manifest", r.stderr)
        self.assertEqual((self.reports / "trivy.status").read_text().strip(), "1")
        r = self.run_tool("trivy", TRIVY_REQUIRE_MANIFEST="false", **v)
        self.assertEqual(r.returncode, 0, r.stderr)


class TestPluginRunner(ScriptTestCase):
    def prepared(self, tools="gitleaks semgrep trivy checkov"):
        r = self.prepare_pr(SCAN_TOOLS=tools)
        self.assertEqual(r.returncode, 0, r.stderr)
        return {**self.scan_vars(), "SCAN_MODE": "pr", "SCAN_TOOLS": tools}

    def test_unknown_tool_fails(self):
        r = self.run_tool("nosuchtool")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not found", r.stderr)

    def test_template_folder_is_not_runnable(self):
        r = self.run_tool("_template")
        self.assertNotEqual(r.returncode, 0)

    def test_image_comes_from_tool_env(self):
        v = self.prepared()
        self.run_tool("gitleaks", **v)
        image = self.docker_calls()[0]["image"]
        self.assertTrue(image.startswith("ghcr.io/gitleaks/gitleaks:"), image)
        self.assertTrue(self.docker_calls()[0]["mounts"]["/cfg"].endswith("tools/gitleaks"))

    def test_sarif_plugin_end_to_end(self):
        v = self.prepared()
        for tool in ("gitleaks", "semgrep", "trivy", "checkov"):
            r = self.run_tool(tool, **v)
            self.assertEqual(r.returncode, 0, f"{tool}: {r.stderr}")
        self.assertTrue((self.reports / "checkov.json").exists())
        self.assertTrue((self.reports / "sarif" / "checkov.sarif").exists(), "SARIF tools feed the Scans tab")
        gate = self.run_gate("gitleaks semgrep trivy checkov")
        self.assertEqual(gate.returncode, 0, gate.stdout + gate.stderr)

    def test_sarif_plugin_findings_reach_the_gate(self):
        v = self.prepared()
        sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "checkov", "rules": [
            {"id": "CKV_X", "properties": {"security-severity": "9.8"}}]}},
            "results": [{"ruleId": "CKV_X", "message": {"text": "bad"}}]}]}
        for tool in ("gitleaks", "semgrep", "trivy"):
            self.run_tool(tool, **v)
        self.run_tool("checkov", FAKE_SARIF_OUTPUT=json.dumps(sarif), **v)
        gate = self.run_gate("gitleaks semgrep trivy checkov")
        # repo policy for checkov: fail_on [] / warn_on [CRITICAL, HIGH, MEDIUM]
        self.assertEqual(gate.returncode, 0, gate.stdout)
        result = json.loads((self.reports / "gate-result.json").read_text())
        self.assertEqual(result["counts"]["checkov"]["warning"], 1)
        self.assertEqual(result["findings"][0]["severity"], "CRITICAL")

    def test_suppression_files_follow_enabled_tools(self):
        # .checkov.yaml is only neutralised when checkov is enabled for the app
        work = self.dir / "w"
        git(self.dir, "clone", "--quiet", str(self.origin), str(work))
        git(work, "checkout", "--quiet", "-b", "with-checkov-config", self.dev_sha)
        (work / ".checkov.yaml").write_text("skip-check: [CKV_DOCKER_2]\n")
        git(work, "add", ".")
        git(work, "commit", "--quiet", "-m", "checkov config")
        sha = git(work, "rev-parse", "HEAD")
        git(work, "push", "--quiet", "origin", "with-checkov-config")
        git(self.app, "fetch", "--quiet", "origin")

        r = self.run_script("prepare-target.sh", SCAN_MODE="ci", APP_REF="refs/heads/with-checkov-config",
                            APP_VERSION=sha, SCAN_TOOLS="gitleaks semgrep trivy")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.app / ".checkov.yaml").exists())

        r = self.run_script("prepare-target.sh", SCAN_MODE="ci", APP_REF="refs/heads/with-checkov-config",
                            APP_VERSION=sha, SCAN_TOOLS="gitleaks semgrep trivy checkov")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.app / ".checkov.yaml").exists())
        ctx = json.loads((self.reports / "scan-context.json").read_text())
        self.assertIn(".checkov.yaml", ctx["neutralized_files"])
        self.assertEqual(ctx["tools"], ["gitleaks", "semgrep", "trivy", "checkov"])

    def test_prepare_rejects_unknown_tool(self):
        r = self.prepare_pr(SCAN_TOOLS="gitleaks nosuchtool")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("nosuchtool", r.stderr)


if __name__ == "__main__":
    unittest.main()
