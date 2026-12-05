"""Integration tests for the image flow of the envelope:

  app build job     modules/steps/save-image.yml (inline script: docker save + metadata)
  security_image    resolve_app.py -> prepare-image-scan.sh -> run-tool.sh trivy-image
                    -> sbom.sh image -> security_gate.py --target image

The app team builds the image (any way it likes); the security stage only
receives the published artifact.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_scripts import ROOT, SCRIPTS, ScriptTestCase  # noqa: E402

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


def save_image_script() -> str:
    steps = yaml.safe_load((ROOT / "modules" / "steps" / "save-image.yml").read_text())["steps"]
    script = steps[0]["bash"]
    assert "${{" not in script, "the inline script must only use environment variables"
    return script


class ImageFlowTestCase(ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.image_dir = self.dir / "artifact" / "image"
        self.reports_image = self.dir / "reports-image"

    def save_image(self, image_ref="dev-01:42", **env):
        script = self.dir / "save-image.sh"
        script.write_text(save_image_script())
        full_env = {**os.environ, "PATH": self.path, "FAKE_DOCKER_LOG": str(self.docker_log),
                    "IMAGE_REF": image_ref, "OUT_DIR": str(self.image_dir), "COMMIT": self.dev_sha,
                    "REPOSITORY": "https://dev.azure.com/acme/dev-01/_git/dev-01", "RUN_ID": "42", **env}
        return subprocess.run(["bash", str(script)], env=full_env, capture_output=True, text=True)

    def image_env(self, **env):
        return {"IMAGE_DIR": str(self.image_dir), "REPORT_DIR": str(self.reports_image), "SCAN_MODE": "ci",
                "APP_NAME": "dev-01", "SCAN_TOOLS": "trivy-image", "SCAN_TARGET": "image", **env}

    def image_scan(self, trivy_output=None, **env):
        r = self.run_script("prepare-image-scan.sh", **self.image_env(**env))
        self.assertEqual(r.returncode, 0, r.stderr)
        v = self.scan_vars()
        extra = {"FAKE_TRIVY_IMAGE_OUTPUT": json.dumps(trivy_output)} if trivy_output else {}
        r = self.run_tool("trivy-image", IMAGE_TAR=v["IMAGE_TAR"], REPORT_DIR=str(self.reports_image),
                          SCAN_TARGET="image", **extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return subprocess.run(
            ["python3", str(SCRIPTS / "security_gate.py"), "--policy", str(ROOT / "policies/security-gates.yaml"),
             "--exceptions", str(ROOT / "policies/exceptions.yaml"), "--tools-dir", str(ROOT / "tools"),
             "--switches", str(ROOT / "policies/switches.yaml"), "--target", "image",
             "--tools", "trivy-image", "--reports-dir", str(self.reports_image), "--mode", "ci", "--repo-name", "dev-01"],
            capture_output=True, text=True,
        )


class TestSaveImage(ImageFlowTestCase):
    def test_saves_tarball_and_metadata(self):
        r = self.save_image()
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertTrue((self.image_dir / "image.tar").stat().st_size > 0)
        meta = json.loads((self.image_dir / "image-metadata.json").read_text())
        self.assertEqual(meta["image_ref"], "dev-01:42")
        self.assertEqual(meta["commit"], self.dev_sha)
        self.assertEqual(meta["run_id"], "42")
        self.assertEqual(len(meta["tar_sha256"]), 64)

    def test_rejects_invalid_reference(self):
        r = self.save_image(image_ref="dev-01:42; rm -rf /")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("invalid image reference", r.stdout)

    def test_undefined_macros_are_dropped(self):
        r = self.save_image(COMMIT="$(Build.SourceVersion)")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIsNone(json.loads((self.image_dir / "image-metadata.json").read_text())["commit"])


class TestImageScan(ImageFlowTestCase):
    def test_clean_image_passes_with_metrics(self):
        self.assertEqual(self.save_image().returncode, 0)
        gate = self.image_scan()
        self.assertEqual(gate.returncode, 0, gate.stdout + gate.stderr)
        trivy = next(c for c in self.docker_calls() if c.get("entrypoint") == "trivy" and c["args"][0] == "image")
        self.assertIn("/image/image.tar", trivy["args"])
        self.assertEqual(trivy["mounts"]["/image"], str(self.image_dir))
        ctx = json.loads((self.reports_image / "scan-context.json").read_text())
        self.assertEqual(ctx["target_sha"], self.dev_sha)
        self.assertIn("container image dev-01:42", (self.reports_image / "security-summary.md").read_text())
        metrics = json.loads((self.reports_image / "metrics.json").read_text())
        self.assertEqual((metrics["target"], metrics["decision"]), ("image", "PASSED"))
        self.assertIsNotNone(metrics["tools"]["trivy-image"]["duration_seconds"])

    def test_fixable_critical_and_secret_in_image_block(self):
        self.save_image()
        gate = self.image_scan(TRIVY_IMAGE_REPORT)
        self.assertEqual(gate.returncode, 1, gate.stdout)
        result = json.loads((self.reports_image / "gate-result.json").read_text())
        status = {f["rule_id"]: f["status"] for f in result["findings"]}
        self.assertEqual(status["CVE-2024-0001"], "blocking")   # fixable critical
        self.assertEqual(status["CVE-2024-0002"], "warning")    # no fix yet (unfixed_is_warning)
        self.assertEqual(status["github-pat"], "blocking")      # secret baked into the image

    def test_tampered_tarball_is_rejected(self):
        self.save_image()
        with (self.image_dir / "image.tar").open("ab") as fh:
            fh.write(b"tampered")
        r = self.run_script("prepare-image-scan.sh", **self.image_env())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("sha256", r.stderr)

    def test_commit_mismatch_is_reported(self):
        self.save_image()
        r = self.run_script("prepare-image-scan.sh", **self.image_env(APP_VERSION=self.main_sha))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("built from", r.stderr)

    def test_missing_artifact_fails(self):
        r = self.run_script("prepare-image-scan.sh", **self.image_env(IMAGE_DIR=str(self.dir / "nope")))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("save-image.yml", r.stderr)
        self.assertNotIn("SCAN_PREPARED", self.scan_vars())

    def test_trivy_image_requires_tarball(self):
        r = self.run_tool("trivy-image", IMAGE_TAR=str(self.dir / "missing.tar"), SCAN_TARGET="image")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.reports / "trivy-image.status").read_text().strip(), "1")

    def test_source_tool_cannot_run_in_image_job(self):
        r = self.run_tool("gitleaks", SCAN_TARGET="image")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("scans 'source'", r.stderr)

    def test_image_sbom(self):
        self.save_image()
        self.run_script("prepare-image-scan.sh", **self.image_env())
        r = self.run_script("sbom.sh", "image", IMAGE_TAR=str(self.image_dir / "image.tar"),
                            REPORT_DIR=str(self.reports_image))
        self.assertEqual(r.returncode, 0, r.stderr)
        call = [c for c in self.docker_calls() if c.get("entrypoint") == "trivy"][-1]
        self.assertEqual(call["args"][0], "image")
        self.assertIn("cyclonedx", call["args"])
        self.assertTrue((self.reports_image / "sbom" / "image.cdx.json").exists())
