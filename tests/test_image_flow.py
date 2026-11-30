"""Integration tests for the image flow (templates/secure-build.yml):

  stage 1 prepare-target + source tools + gate
  stage 2 checkout-target.sh (scanned commit) + build-image.sh (docker save)
  stage 3 prepare-image-scan.sh + run-tool.sh trivy-image + gate

Each stage runs in a fresh checkout, like a fresh Azure agent; only the
SCAN_TARGET_SHA output variable and the image artifact are passed along.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_scripts import PR_ID, ROOT, SCRIPTS, ScriptTestCase, git  # noqa: E402

TRIVY_IMAGE_REPORT = {
    "Results": [
        {
            "Target": "dev-01:abc (debian 12.5)",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.0.11",
                 "FixedVersion": "3.0.13", "Severity": "CRITICAL", "Title": "fixable critical"},
                {"VulnerabilityID": "CVE-2024-0002", "PkgName": "zlib", "InstalledVersion": "1.2.13",
                 "FixedVersion": "", "Severity": "CRITICAL", "Title": "no fix yet"},
            ],
        },
        {
            "Target": "/app/settings.py",
            "Secrets": [{"RuleID": "github-pat", "Category": "GitHub", "Severity": "CRITICAL",
                         "Title": "GitHub Personal Access Token", "StartLine": 3}],
        },
    ]
}


class ImageFlowTestCase(ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.image_dir = self.dir / "artifact" / "image-dev-01"

    def stage1(self, **env):
        r = self.prepare_pr(**env)
        self.assertEqual(r.returncode, 0, r.stderr)
        return self.scan_vars()["SCAN_TARGET_SHA"]

    def fresh_checkout(self):
        """Stage 2 runs on a new agent: new clone of the default branch."""
        shutil.rmtree(self.app)
        git(self.dir, "clone", "--quiet", str(self.origin), str(self.app))

    def build(self, sha, **env):
        r = self.run_script("checkout-target.sh", SCAN_TARGET_SHA=sha, PR_ID=PR_ID, **env)
        if r.returncode != 0:
            return r
        (self.app / "Dockerfile").exists() or self._add_dockerfile()
        return self.run_script("build-image.sh", APP_NAME="dev-01", SCAN_TARGET_SHA=sha,
                               IMAGE_DIR=str(self.image_dir), **env)

    def _add_dockerfile(self):
        (self.app / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY . /app\n")

    def image_scan(self, trivy_output=None):
        self.reports_image = self.dir / "reports-image"
        env = dict(IMAGE_DIR=str(self.image_dir), REPORT_DIR=str(self.reports_image), SCAN_MODE="ci",
                   APP_NAME="dev-01", SCAN_TOOLS="trivy-image")
        r = self.run_script("prepare-image-scan.sh", **env)
        self.assertEqual(r.returncode, 0, r.stderr)
        v = self.scan_vars()
        extra = {"FAKE_TRIVY_IMAGE_OUTPUT": json.dumps(trivy_output)} if trivy_output else {}
        r = self.run_tool("trivy-image", IMAGE_TAR=v["IMAGE_TAR"], REPORT_DIR=str(self.reports_image), **extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return subprocess.run(
            ["python3", str(SCRIPTS / "security_gate.py"), "--policy", str(ROOT / "policies/security-gates.yaml"),
             "--exceptions", str(ROOT / "policies/exceptions.yaml"), "--tools-dir", str(ROOT / "tools"),
             "--tools", "trivy-image", "--reports-dir", str(self.reports_image), "--mode", "ci", "--repo-name", "dev-01"],
            capture_output=True, text=True,
        )


class TestCheckoutTarget(ImageFlowTestCase):
    def test_builds_from_the_scanned_pr_merge_commit(self):
        sha = self.stage1()
        self.assertEqual(sha, self.merge_sha)
        self.fresh_checkout()  # new agent: refs/pull/* not fetched yet
        r = self.run_script("checkout-target.sh", SCAN_TARGET_SHA=sha, PR_ID=PR_ID)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(git(self.app, "rev-parse", "HEAD"), self.merge_sha)
        # the neutralised suppression files of stage 1 are NOT relevant here: clean scanned commit
        self.assertTrue((self.app / ".semgrepignore").exists())

    def test_rejects_missing_output_variable(self):
        for bad in ("", "$(stageDependencies.source_security.security_scan.outputs['prepare.SCAN_TARGET_SHA'])", "main"):
            with self.subTest(bad=bad):
                r = self.run_script("checkout-target.sh", SCAN_TARGET_SHA=bad)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("SCAN_TARGET_SHA", r.stderr)

    def test_unknown_commit_fails(self):
        r = self.run_script("checkout-target.sh", SCAN_TARGET_SHA="0" * 40)
        self.assertNotEqual(r.returncode, 0)


class TestBuildImage(ImageFlowTestCase):
    def test_build_and_save_artifact(self):
        sha = self.stage1()
        self.fresh_checkout()
        r = self.build(sha)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertTrue((self.image_dir / "image.tar").stat().st_size > 0)
        meta = json.loads((self.image_dir / "image-metadata.json").read_text())
        self.assertEqual(meta["commit"], self.merge_sha)
        self.assertEqual(meta["image_ref"], f"dev-01:{self.merge_sha[:12]}")
        build = next(c for c in self.docker_calls() if c.get("command") == "build")
        self.assertIn("--pull", build["args"])
        self.assertIn(f"org.opencontainers.image.revision={self.merge_sha}", build["args"])
        self.assertEqual(self.scan_vars()["IMAGE_REF"], meta["image_ref"])

    def test_dockerfile_path_traversal_is_rejected(self):
        sha = self.stage1()
        r = self.build(sha, IMAGE_DOCKERFILE="../../etc/Dockerfile")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("without '..'", r.stderr)

    def test_missing_dockerfile(self):
        sha = self.stage1()
        r = self.build(sha, IMAGE_DOCKERFILE="docker/Nope.Dockerfile")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Dockerfile not found", r.stderr)

    def test_build_failure_fails_the_step(self):
        sha = self.stage1()
        r = self.build(sha, FAKE_DOCKER_BUILD_EXIT="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.image_dir / "image.tar").exists())


class TestImageScan(ImageFlowTestCase):
    def built(self):
        sha = self.stage1()
        self.fresh_checkout()
        r = self.build(sha)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_clean_image_passes(self):
        self.built()
        gate = self.image_scan()
        self.assertEqual(gate.returncode, 0, gate.stdout + gate.stderr)
        trivy = next(c for c in self.docker_calls() if c.get("entrypoint") == "trivy" and c["args"][0] == "image")
        self.assertIn("/image/image.tar", trivy["args"])
        self.assertEqual(trivy["mounts"]["/image"], str(self.image_dir))
        ctx = json.loads((self.reports_image / "scan-context.json").read_text())
        self.assertEqual(ctx["target_sha"], self.merge_sha)
        self.assertIn("container image dev-01:", (self.reports_image / "security-summary.md").read_text())

    def test_fixable_critical_and_secret_in_image_block(self):
        self.built()
        gate = self.image_scan(TRIVY_IMAGE_REPORT)
        self.assertEqual(gate.returncode, 1, gate.stdout)
        result = json.loads((self.reports_image / "gate-result.json").read_text())
        status = {f["rule_id"]: f["status"] for f in result["findings"]}
        self.assertEqual(status["CVE-2024-0001"], "blocking")   # fixable critical
        self.assertEqual(status["CVE-2024-0002"], "warning")    # no fix yet (unfixed_is_warning)
        self.assertEqual(status["github-pat"], "blocking")      # secret baked into the image

    def test_missing_artifact_fails(self):
        r = self.run_script("prepare-image-scan.sh", IMAGE_DIR=str(self.dir / "nope"), SCAN_MODE="ci",
                            APP_NAME="dev-01", SCAN_TOOLS="trivy-image")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("SCAN_PREPARED", self.scan_vars())

    def test_trivy_image_requires_tarball(self):
        r = self.run_tool("trivy-image", IMAGE_TAR=str(self.dir / "missing.tar"))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.reports / "trivy-image.status").read_text().strip(), "1")
