"""Tests for the DefectDojo integration: registry block, generated variables, and
scripts/defectdojo_import.py against a local HTTP server that records the requests."""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import textwrap
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import defectdojo_import as ddi  # noqa: E402
import generate_pipelines as gen  # noqa: E402
from test_generator import BASE, load  # noqa: E402


def parse_multipart(body: bytes, content_type: str) -> tuple[dict[str, str], bytes]:
    boundary = content_type.split("boundary=", 1)[1].encode()
    fields, file_content = {}, b""
    for part in body.split(b"--" + boundary):
        if b"Content-Disposition" not in part:
            continue
        head, _, data = part.partition(b"\r\n\r\n")
        data = data[:-2] if data.endswith(b"\r\n") else data
        name = head.split(b'name="', 1)[1].split(b'"', 1)[0].decode()
        if b"filename=" in head:
            file_content = data
        else:
            fields[name] = data.decode()
    return fields, file_content


class FakeDojo(BaseHTTPRequestHandler):
    requests: list = []
    status = 201

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers["Content-Length"]))
        fields, content = parse_multipart(body, self.headers["Content-Type"])
        FakeDojo.requests.append({"path": self.path, "auth": self.headers["Authorization"],
                                  "fields": fields, "file": content})
        self.send_response(FakeDojo.status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"test_id": 7, "product_id": 3}).encode())

    def log_message(self, *args):
        pass


class RegistryTestCase(unittest.TestCase):
    def test_block_and_generated_variables(self):
        base = BASE.replace("defaults:", "defectdojo:\n  enabled: true\n  url: http://dojo.local:8080/\n"
                                          "  variable_group: dojo-keys\ndefaults:", 1)
        reg = load("- name: x\n", base)
        self.assertEqual((reg.defectdojo.url, reg.defectdojo.variable_group), ("http://dojo.local:8080", "dojo-keys"))
        out = yaml.safe_load(gen.render_defectdojo_variables(reg.defectdojo))["variables"]
        self.assertEqual(out[0], {"group": "dojo-keys"})
        self.assertEqual(out[1], {"name": "CISD_DEFECTDOJO", "value": "on"})
        off = yaml.safe_load(gen.render_defectdojo_variables(gen.DefectDojo()))["variables"]
        self.assertEqual(off, [{"name": "CISD_DEFECTDOJO", "value": "off"}])

    def test_validation(self):
        cases = {
            "defectdojo.url": "defectdojo:\n  enabled: true\n  url: ftp://x\n",
            "unknown key": "defectdojo:\n  enable: true\n",
            "minimum_severity": "defectdojo:\n  minimum_severity: Severe\n",
        }
        for expected, block in cases.items():
            with self.subTest(expected), self.assertRaisesRegex(gen.RegistryError, expected):
                load("- name: x\n", BASE.replace("defaults:", block + "defaults:", 1))

    def test_every_security_job_gets_the_variables_and_the_step(self):
        for job in ("source-scan-job.yml", "image-scan-job.yml"):
            variables = yaml.safe_load((ROOT / "modules" / job).read_text())["jobs"][0]["variables"]
            self.assertIn({"template": "generated/defectdojo-variables.yml"}, variables, job)
        steps = yaml.safe_load((ROOT / "modules" / "steps" / "gate.yml").read_text())["steps"]
        step = next(s for s in steps if s.get("displayName") == "Send findings to DefectDojo")
        self.assertTrue(step["continueOnError"])
        self.assertEqual(step["env"], {"DEFECTDOJO_API_KEY": "$(DEFECTDOJO_API_KEY)"})
        self.assertIn("eq(variables['CISD_DEFECTDOJO'], 'on')", step["condition"])
        gate_index = next(i for i, s in enumerate(steps) if str(s.get("displayName", "")).startswith("Security gate"))
        self.assertGreater(steps.index(step), gate_index)


class ImportTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), FakeDojo)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        FakeDojo.requests, FakeDojo.status = [], 201
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.config, self.reports = d / "config", d / "reports"
        (self.config / "apps").mkdir(parents=True)
        shutil.copytree(ROOT / "policies", self.config / "policies")
        self.reports.mkdir()
        self.write_registry(enabled=True)
        for tool, status in (("gitleaks", "0"), ("semgrep", "0"), ("trivy", "1")):
            (self.reports / f"{tool}.json").write_text(json.dumps({"tool": tool}))
            (self.reports / f"{tool}.status").write_text(status + "\n")
        (self.reports / "scan-context.json").write_text(json.dumps({"target_sha": "abc123"}))
        self.env = {
            "CISD_CONFIG_DIR": str(self.config), "SEC_DIR": str(ROOT), "REPORT_DIR": str(self.reports),
            "APP_NAME": "dev-01", "SCAN_MODE": "ci", "SCAN_TARGET": "source", "APP_REF": "refs/heads/main",
            "SCAN_TOOLS": "gitleaks semgrep trivy", "SCAN_HISTORY_RANGE": "aaa..bbb", "SCAN_BASELINE_SHA": "none",
            "DEFECTDOJO_API_KEY": "secret-key", "BUILD_BUILDID": "42", "TF_BUILD": "",
            "APP_URL": "https://org@dev.azure.com/org/dev-01/_git/dev-01",
            "DEFECTDOJO_URL": "https://attacker.example",     # must be ignored: URL comes from the registry
        }

    def tearDown(self):
        self.tmp.cleanup()

    def write_registry(self, enabled: bool):
        (self.config / "apps" / "registry.yaml").write_text(textwrap.dedent(f"""
            version: 2
            security: {{project: dev-01, envelope_ref: refs/tags/v2}}
            defectdojo:
              enabled: {str(enabled).lower()}
              url: {getattr(self, 'url', 'http://x')}
              product_type: cisd-security
            defaults: {{project: dev-01}}
            apps:
              - name: dev-01
        """))

    def run_import(self, **overrides):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {**self.env, **overrides}, clear=False), redirect_stdout(out), \
                redirect_stderr(err):
            code = ddi.main()
        self.out = out.getvalue() + err.getvalue()
        return code

    def test_default_branch_ci_scan(self):
        self.assertEqual(self.run_import(), 0, self.out)
        sent = {r["fields"]["test_title"]: r for r in FakeDojo.requests}
        self.assertEqual(set(sent), {"gitleaks", "semgrep"})               # trivy failed: not sent
        self.assertIn("trivy: scanner did not complete", self.out)
        g, s = sent["gitleaks"]["fields"], sent["semgrep"]["fields"]
        self.assertEqual(sent["gitleaks"]["path"], "/api/v2/reimport-scan/")
        self.assertEqual(sent["gitleaks"]["auth"], "Token secret-key")
        self.assertEqual((g["scan_type"], g["product_name"], g["engagement_name"], g["product_type_name"]),
                         ("Gitleaks Scan", "dev-01", "main", "cisd-security"))
        self.assertEqual(g["close_old_findings"], "false")      # push range only: must not close older secrets
        self.assertEqual(s["close_old_findings"], "true")       # full semgrep scan of main
        self.assertEqual(s["scan_type"], "Semgrep JSON Report")
        self.assertEqual((g["commit_hash"], g["build_id"]), ("abc123", "42"))
        self.assertEqual(g["source_code_management_uri"], "https://dev.azure.com/org/dev-01/_git/dev-01")
        self.assertEqual(json.loads(sent["gitleaks"]["file"]), {"tool": "gitleaks"})
        self.assertIn(f"{self.url}/product/3", self.out)

    def test_full_scan_closes_old_findings_for_every_tool(self):
        self.assertEqual(self.run_import(SCAN_MODE="full", SCAN_HISTORY_RANGE="none"), 0, self.out)
        self.assertTrue(all(r["fields"]["close_old_findings"] == "true" for r in FakeDojo.requests))

    def test_pull_requests_and_feature_branches_are_not_sent(self):
        self.assertEqual(self.run_import(SCAN_MODE="pr"), 0)
        self.assertEqual(self.run_import(APP_REF="refs/heads/feature/x"), 0)
        self.assertEqual(FakeDojo.requests, [])
        self.assertIn("only the default branch", self.out)

    def test_disabled(self):
        self.write_registry(enabled=False)
        self.assertEqual(self.run_import(), 0)
        self.assertEqual(FakeDojo.requests, [])

    def test_missing_key_is_a_warning_not_a_gate_failure(self):
        self.assertEqual(self.run_import(DEFECTDOJO_API_KEY="$(DEFECTDOJO_API_KEY)"), 1)
        self.assertIn("DEFECTDOJO_API_KEY is not available", self.out)
        self.assertEqual(FakeDojo.requests, [])

    def test_server_error_reported(self):
        FakeDojo.status = 400
        self.assertEqual(self.run_import(), 1)
        self.assertIn("HTTP 400", self.out)

    def test_unreachable_server(self):
        self.write_registry(enabled=True)
        text = (self.config / "apps" / "registry.yaml").read_text().replace(self.url, "http://127.0.0.1:9")
        (self.config / "apps" / "registry.yaml").write_text(text)
        self.assertEqual(self.run_import(), 1)
        self.assertIn("cannot reach DefectDojo", self.out)

    def test_image_target(self):
        (self.reports / "trivy-image.json").write_text("{}")
        (self.reports / "trivy-image.status").write_text("0\n")
        self.assertEqual(self.run_import(SCAN_TARGET="image", SCAN_TOOLS="trivy-image"), 0, self.out)
        f = FakeDojo.requests[0]["fields"]
        self.assertEqual((f["test_title"], f["scan_type"], f["close_old_findings"]), ("trivy-image", "Trivy Scan", "true"))
        self.assertIn("image", f["tags"])


if __name__ == "__main__":
    unittest.main()
