"""Tests for the SecureOne integration (scripts/secureone_upload.py + registry block)."""
from __future__ import annotations

import email.parser
import email.policy
import io
import json
import os
import sys
import tempfile
import textwrap
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import generate_pipelines as gen  # noqa: E402
import secureone_upload as so  # noqa: E402
import security_gate as gate  # noqa: E402

REGISTRY = """
version: 2
security: {project: Sec, envelope_ref: refs/tags/v2}
secureone:
  enabled: true
  url: URL
  asset_group: 7
defaults:
  project: Proj
apps:
  - name: dev-01
  - name: dev-02
    project: Shop
"""


def parse_form(headers, body: bytes) -> dict[str, tuple[str | None, bytes]]:
    msg = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
        f"Content-Type: {headers['Content-Type']}\r\n\r\n".encode() + body)
    out = {}
    for part in msg.iter_parts():
        out[part.get_param("name", header="content-disposition")] = (
            part.get_filename(), part.get_payload(decode=True))
    return out


class FakeSecureOne:
    """A local HTTP server that records the uploads and answers with `codes` in turn."""

    def __init__(self, codes=(201,)):
        self.requests: list[dict] = []
        self.codes = list(codes)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.requests.append({"path": self.path, "headers": dict(self.headers),
                                       "form": parse_form(self.headers, body)})
                code = outer.codes.pop(0) if len(outer.codes) > 1 else outer.codes[0]
                self.send_response(code)
                self.end_headers()
                self.wfile.write(b'{"detail": "ok"}' if code < 300 else b'{"detail": "bad token"}')

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class RegistryTests(unittest.TestCase):
    def load(self, text: str):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "registry.yaml"
            path.write_text(textwrap.dedent(text), encoding="utf-8")
            return gen.load_registry(path, gate.discover_tools(ROOT / "tools"))

    def test_default_is_off(self):
        reg = self.load(REGISTRY.replace("secureone:\n  enabled: true\n  url: URL\n  asset_group: 7\n", ""))
        self.assertFalse(reg.secureone.enabled)
        self.assertIn("value: 'off'", gen.render_secureone_variables(reg.secureone))

    def test_enabled_block(self):
        reg = self.load(REGISTRY.replace("URL", "https://so.example.com/"))
        self.assertEqual(reg.secureone.url, "https://so.example.com")
        self.assertEqual(reg.secureone.asset_group, "7")
        text = gen.render_secureone_variables(reg.secureone)
        self.assertIn("- group: cicd-secureone", text)
        self.assertIn("value: 'on'", text)

    def test_invalid_values_are_rejected(self):
        for old, new, msg in (
            ("url: URL", "url: ftp://x", "secureone.url"),
            ("url: URL", "url: https://so.example.com\n  colour: red", "unknown key"),
            ("asset_group: 7", "asset_group: '7; rm -rf'", "asset group id"),
            ("asset_group: 7", "asset_group: ''", "asset_group is empty"),
            ("asset_group: 7", "asset_group: 7\n  variable_group: 'a$b'", "variable group name"),
            ("asset_group: 7", "asset_group: {id: 7}", "asset group"),
        ):
            with self.subTest(new=new):
                with self.assertRaisesRegex(gen.RegistryError, msg.replace("[", r"\[").replace("]", r"\]")):
                    self.load(REGISTRY.replace(old, new).replace("URL", "https://so.example.com"))

    def test_every_tool_declares_a_scanner_name(self):
        names = {t: gate.read_tool_env(ROOT / "tools" / t / "tool.env").get("TOOL_SECUREONE_SCANNER")
                 for t in gate.discover_tools(ROOT / "tools")}
        self.assertEqual(names["semgrep"], "semgrep")
        self.assertEqual(names["gitleaks"], "gitleaks")
        self.assertEqual(names["trivy"], "trivy")
        self.assertTrue(all(v is not None for v in names.values()), names)


class UploadTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeSecureOne()
        self.addCleanup(self.server.close)
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "apps").mkdir()
        (self.tmp / "apps" / "registry.yaml").write_text(textwrap.dedent(REGISTRY.replace("URL", self.server.url)))
        self.reports = self.tmp / "reports"
        self.reports.mkdir()
        for tool in ("gitleaks", "semgrep", "trivy", "checkov"):
            (self.reports / f"{tool}.json").write_text(json.dumps({"tool": tool}))
            (self.reports / f"{tool}.status").write_text("0\n")
        self.env = {
            "CICD_CONFIG_DIR": str(self.tmp), "REPORT_DIR": str(self.reports), "APP_NAME": "dev-02",
            "SCAN_MODE": "ci", "SCAN_TOOLS": "gitleaks semgrep trivy checkov", "SECUREONE_TOKEN": "s3cret",
            "APP_REF": "refs/heads/feature/login", "APP_URL": "https://acme@dev.azure.com/acme/Shop/_git/dev-02",
            "PR_SOURCE_BRANCH": "", "TF_BUILD": "",
        }
        patcher = mock.patch("time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_upload(self, **overrides):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {**self.env, **overrides}), redirect_stdout(out), redirect_stderr(err):
            rc = so.main([])
        return rc, out.getvalue() + err.getvalue()

    def test_sends_one_request_per_scanner(self):
        rc, log = self.run_upload()
        self.assertEqual(rc, 0, log)
        self.assertEqual([r["form"]["scanner"][1].decode() for r in self.server.requests],
                         ["gitleaks", "semgrep", "trivy"])          # checkov has no scanner name
        req = self.server.requests[1]
        self.assertEqual(req["path"], "/api/report/upload-webhook/")
        self.assertEqual(req["headers"]["Authorization"], "Token s3cret")
        self.assertEqual(req["form"]["asset_group"][1], b"7")
        self.assertEqual(req["form"]["file"], ("semgrep.json", b'{"tool": "semgrep"}'))
        self.assertEqual(json.loads(req["form"]["asset_data"][1]), {
            "asset_type": "repository", "name": "Shop/dev-02",
            "repo_url": "https://dev.azure.com/acme/Shop/_git/dev-02", "branch": "feature/login"})
        self.assertNotIn("s3cret", log)
        summary = json.loads((self.reports / "secureone-upload.json").read_text())
        self.assertEqual([r["result"] for r in summary["reports"]],
                         ["sent", "sent", "sent", "skipped: no TOOL_SECUREONE_SCANNER"])

    def test_failed_scanner_is_not_sent(self):
        (self.reports / "semgrep.status").write_text("2\n")
        rc, log = self.run_upload()
        self.assertEqual(rc, 0)
        self.assertNotIn("semgrep", [r["form"]["scanner"][1].decode() for r in self.server.requests])
        self.assertIn("semgrep: not sent", log)

    def test_pull_requests_are_skipped_by_default(self):
        rc, log = self.run_upload(SCAN_MODE="pr", PR_SOURCE_BRANCH="refs/heads/feature/x")
        self.assertEqual((rc, self.server.requests), (0, []))
        self.assertIn("pull request scan", log)

    def test_pull_requests_use_the_source_branch_when_enabled(self):
        reg = self.tmp / "apps" / "registry.yaml"
        reg.write_text(reg.read_text().replace("asset_group: 7", "asset_group: 7\n  pull_requests: true"))
        rc, _ = self.run_upload(SCAN_MODE="pr", PR_SOURCE_BRANCH="refs/heads/feature/x",
                                APP_REF="refs/pull/5/merge")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(self.server.requests[0]["form"]["asset_data"][1])["branch"], "feature/x")

    def test_disabled_at_run_time_sends_nothing(self):
        reg = self.tmp / "apps" / "registry.yaml"
        reg.write_text(reg.read_text().replace("enabled: true", "enabled: false"))
        rc, log = self.run_upload()
        self.assertEqual((rc, self.server.requests), (0, []))
        self.assertIn("nothing to send", log)

    def test_missing_token_warns_and_fails_the_step(self):
        rc, log = self.run_upload(SECUREONE_TOKEN="$(SECUREONE_TOKEN)")
        self.assertEqual((rc, self.server.requests), (1, []))
        self.assertIn("SECUREONE_TOKEN is empty", log)

    def test_refused_upload_fails_the_step_without_retry(self):
        self.server.codes = [401]
        rc, log = self.run_upload(SCAN_TOOLS="semgrep")
        self.assertEqual(rc, 1)
        self.assertEqual(len(self.server.requests), 1)
        self.assertIn("HTTP 401", log)
        self.assertIn("bad token", log)

    def test_server_errors_are_retried(self):
        self.server.codes = [503, 502, 201]
        rc, log = self.run_upload(SCAN_TOOLS="semgrep")
        self.assertEqual(rc, 0, log)
        self.assertEqual(len(self.server.requests), 3)

    def test_unreachable_server(self):
        reg = self.tmp / "apps" / "registry.yaml"
        reg.write_text(reg.read_text().replace(self.server.url, "http://127.0.0.1:9"))
        rc, log = self.run_upload(SCAN_TOOLS="semgrep")
        self.assertEqual(rc, 1)
        self.assertIn("no answer", log)


class TemplateTests(unittest.TestCase):
    def test_step_runs_after_the_gate_and_never_blocks(self):
        text = (ROOT / "modules" / "steps" / "gate.yml").read_text()
        self.assertLess(text.index("Security gate"), text.index("Send reports to SecureOne"))
        step = text[text.index("Send reports to SecureOne") - 200:text.index("Publish security reports")]
        self.assertIn("continueOnError: true", step)
        self.assertIn("eq(variables['CICD_SECUREONE'], 'on')", step)
        self.assertIn("SECUREONE_TOKEN: $(SECUREONE_TOKEN)", step)

    def test_both_jobs_include_the_generated_variables(self):
        for job in ("source-scan-job.yml", "image-scan-job.yml"):
            self.assertIn("generated/secureone-variables.yml", (ROOT / "modules" / job).read_text())


if __name__ == "__main__":
    unittest.main()
