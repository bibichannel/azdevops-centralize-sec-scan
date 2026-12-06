"""Tests for scripts/compliance_audit.py with an in-memory fake of the Azure DevOps API."""
from __future__ import annotations

import copy
import datetime as dt
import sys
import textwrap
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import compliance_audit as audit  # noqa: E402
from test_generator import BASE, load  # noqa: E402

NOW = dt.datetime(2026, 12, 5, 8, 0, tzinfo=dt.timezone.utc)
CFG = audit.ComplianceConfig(projects=["Proj"], ignore_repos={"proj/docs"}, allowed_refs=["refs/tags/v2"],
                             allowed_versions=["2.0.0"], pipeline_path="/azure-pipelines.yml",
                             reviewer_group="[Proj]\\Security", max_days_since_last_run=14)

APP_PIPELINE = textwrap.dedent("""
    trigger: [main]
    resources:
      repositories:
        - repository: security
          type: git
          name: Sec/cisd-security
          ref: refs/tags/v2
    extends:
      template: templates/envelope.yml@security
      parameters:
        appName: dev-01
        buildStages:
          - stage: build
            jobs: [{job: b, steps: [{script: make}]}]
""")

FINAL_YAML = {
    "stages": [
        {"stage": "security_source", "dependsOn": [], "jobs": [{"job": "security_scan"}],
         "variables": [{"name": "CISD_ENVELOPE_VERSION", "value": "2.0.0"}]},
        {"stage": "build", "dependsOn": ["security_source"], "jobs": [{"job": "b"}]},
        {"stage": "security_image", "dependsOn": ["security_source", "build"], "jobs": [{"job": "image_scan"}]},
        {"stage": "deploy", "dependsOn": ["security_source", "security_image"],
         "jobs": [{"deployment": "deploy", "environment": "prod"}]},
    ],
}


class FakeApi:
    def __init__(self):
        self.repos = {"Proj": [{"id": "r1", "name": "dev-01"}, {"id": "r2", "name": "dev-04"},
                               {"id": "r3", "name": "docs"}]}
        self.defs = {
            "Proj": [
                {"id": 11, "name": "sec-dev-01-pr"},
                {"id": 12, "name": "dev-01", "repository": "r1", "process": {"yamlFilename": "azure-pipelines.yml"}},
                {"id": 13, "name": "sec-dev-04-pr"},
            ],
            "Sec": [{"id": 21, "name": "sec-dev-01-full"}, {"id": 22, "name": "sec-dev-04-full"},
                    {"id": 23, "name": "sec-dev-04-ci"}],
        }
        self.files = {("r1", "/azure-pipelines.yml"): APP_PIPELINE}
        self.final = {12: yaml.safe_dump(FINAL_YAML)}
        ok = {"id": 100, "result": "succeeded", "finishTime": "2026-12-04T10:00:00.1234567Z"}
        self.builds = {11: ok, 12: ok, 13: ok, 21: ok, 22: ok, 23: ok}
        self.timelines = {100: [
            {"type": "Stage", "identifier": "security_source", "result": "succeeded",
             "startTime": "2026-12-04T09:50:00Z", "finishTime": "2026-12-04T09:53:20Z"},
            {"type": "Stage", "identifier": "security_image", "result": "succeeded",
             "startTime": "2026-12-04T09:56:00Z", "finishTime": "2026-12-04T09:57:00Z"},
        ]}
        build_policy = lambda def_id: {"type": {"id": audit.BUILD_POLICY}, "isEnabled": True, "isBlocking": True,  # noqa: E731
                                       "settings": {"buildDefinitionId": def_id}}
        self.policy = {
            "r1": [build_policy(11), {"type": {"id": audit.REQUIRED_REVIEWERS_POLICY}, "isEnabled": True,
                                      "isBlocking": True, "settings": {"filenamePatterns": ["/azure-pipelines.yml"]}}],
            "r2": [build_policy(13)],
        }
        self.commit_log = {"r1": [{"commitId": "abcdef123456", "comment": "ci: add deploy stage\nmore",
                                   "author": {"name": "Dev One", "date": "2026-12-01T10:00:00Z"}}]}

    def repositories(self, project):
        return self.repos.get(project, [])

    def file(self, project, repo_id, path, branch):
        try:
            return self.files[(repo_id, path)]
        except KeyError:
            raise audit.NotFound(path) from None

    def definitions(self, project, name=None, repository_id=None):
        out = self.defs.get(project, [])
        if name:
            out = [d for d in out if d["name"] == name]
        if repository_id:
            out = [d for d in out if d.get("repository") == repository_id]
        return out

    def preview(self, project, definition_id):
        if definition_id not in self.final:
            raise audit.ApiError("preview failed")
        return self.final[definition_id]

    def latest_build(self, project, definition_id, branch):
        return self.builds.get(definition_id)

    def timeline(self, project, build_id):
        return self.timelines.get(build_id, [])

    def policies(self, project, repo_id, branch):
        return self.policy.get(repo_id, [])

    def commits(self, project, repo_id, path, branch, since):
        return self.commit_log.get(repo_id, [])


REGISTRY = load("- name: dev-01\n- name: dev-04\n  pipeline: managed\n")


class AuditTestCase(unittest.TestCase):
    def setUp(self):
        self.api = FakeApi()

    def run_audit(self, **kw):
        self.report = audit.run_audit(self.api, REGISTRY, CFG, NOW, **kw)
        return self.report

    def problems(self, severity="error"):
        return [(f["app"], f["check"], f["message"]) for f in self.report["findings"] if f["severity"] == severity]

    def assertProblem(self, check, text, severity="error"):
        msgs = [m for _, c, m in self.problems(severity) if c == check]
        self.assertTrue(any(text in m for m in msgs), f"{check}/{text!r} not in {self.problems(severity)}")


class TestCompliant(AuditTestCase):
    def test_everything_compliant(self):
        report = self.run_audit()
        self.assertEqual(report["counts"]["error"], 0, self.problems())
        self.assertEqual(report["counts"]["warning"], 0, self.problems("warning"))
        self.assertProblem("pipeline-changes", "by Dev One: ci: add deploy stage", "info")
        run = report["telemetry"][0]["runs"][0]
        self.assertEqual(run["stages"]["security_source"], {"result": "succeeded", "seconds": 200})
        self.assertIn("Last runs of the app pipelines", audit.render_markdown(report))


class TestPipelineFile(AuditTestCase):
    def mutate(self, old, new):
        self.api.files[("r1", "/azure-pipelines.yml")] = APP_PIPELINE.replace(old, new)
        self.run_audit()

    def test_not_extending_envelope(self):
        self.mutate("template: templates/envelope.yml@security", "template: my-own.yml")
        self.assertProblem("pipeline-file", "must extend templates/envelope.yml@security")

    def test_fake_security_repository(self):
        self.mutate("name: Sec/cisd-security", "name: Proj/my-fake-security")
        self.assertProblem("pipeline-file", "points to 'Proj/my-fake-security'")

    def test_unpinned_or_old_ref(self):
        self.mutate("ref: refs/tags/v2", "ref: refs/heads/main")
        self.assertProblem("pipeline-file", "not an allowed envelope release")

    def test_wrong_app_name(self):
        self.mutate("appName: dev-01", "appName: dev-04")
        self.assertProblem("pipeline-file", "appName is 'dev-04'")

    def test_missing_file(self):
        del self.api.files[("r1", "/azure-pipelines.yml")]
        self.run_audit()
        self.assertProblem("pipeline-file", "not found")

    def test_no_pipeline_uses_the_file(self):
        self.api.defs["Proj"] = [d for d in self.api.defs["Proj"] if d["id"] != 12]
        self.run_audit()
        self.assertProblem("pipeline", "no pipeline of project Proj runs /azure-pipelines.yml")


class TestExpandedYaml(AuditTestCase):
    def final(self, mutate):
        data = copy.deepcopy(FINAL_YAML)
        mutate(data)
        self.api.final[12] = yaml.safe_dump(data)
        self.run_audit()

    def test_missing_security_stage(self):
        self.final(lambda d: d["stages"].pop(2))
        self.assertProblem("expanded-yaml", "no stage security_image")

    def test_stage_bypassing_security_source(self):
        self.final(lambda d: d["stages"][1].update(dependsOn=[]))
        self.assertProblem("expanded-yaml", "stage build does not depend on security_source")

    def test_deployment_before_image_scan(self):
        self.final(lambda d: d["stages"][1]["jobs"].append({"deployment": "early", "environment": "prod"}))
        self.assertProblem("expanded-yaml", "deployment job early in stage build runs before security_image")

    def test_old_envelope_version(self):
        self.final(lambda d: d["stages"][0].update(variables={"CISD_ENVELOPE_VERSION": "1.0.0"}))
        self.assertProblem("expanded-yaml", "envelope version '1.0.0' is not allowed")

    def test_preview_failure_is_a_warning(self):
        del self.api.final[12]
        self.run_audit()
        self.assertProblem("expanded-yaml", "preview of pipeline dev-01 failed", "warning")


class TestRunsAndPolicies(AuditTestCase):
    def test_last_run_without_security_stages(self):
        self.api.builds[12] = {"id": 101, "result": "succeeded", "finishTime": "2026-12-04T10:00:00Z"}
        self.run_audit()
        self.assertProblem("last-run", "did not run security_source")

    def test_stale_and_failed_runs(self):
        self.api.builds[12] = dict(self.api.builds[12], finishTime="2026-10-01T10:00:00Z")
        self.api.timelines[100][1]["result"] = "failed"
        self.run_audit()
        self.assertProblem("last-run", "days old", "warning")
        self.assertProblem("last-run", "security_image failed", "warning")

    def test_pr_gate_missing_or_optional(self):
        self.api.policy["r1"][0]["isBlocking"] = False
        self.run_audit()
        self.assertProblem("pr-gate", "disabled or optional")
        self.api.policy["r1"].pop(0)
        self.run_audit()
        self.assertProblem("pr-gate", "no Build Validation policy")

    def test_reviewer_policy_missing(self):
        self.api.policy["r1"].pop(1)
        self.run_audit()
        self.assertProblem("reviewer-policy", "/azure-pipelines.yml")

    def test_managed_app_needs_ci_pipeline(self):
        self.api.defs["Sec"] = [d for d in self.api.defs["Sec"] if d["name"] != "sec-dev-04-ci"]
        self.run_audit()
        self.assertProblem("ci-scan", "sec-dev-04-ci not found")

    def test_failed_full_scan_is_a_warning(self):
        self.api.builds[21] = dict(self.api.builds[21], result="failed")
        self.run_audit()
        self.assertProblem("full-scan", "last run of sec-dev-01-full failed", "warning")


class TestUnregistered(AuditTestCase):
    def test_new_repository_is_reported(self):
        self.api.repos["Proj"].append({"id": "r9", "name": "new-service"})
        self.api.repos["Proj"].append({"id": "r8", "name": "old", "isDisabled": True})
        self.run_audit()
        self.assertProblem("unregistered", "Proj/new-service")
        self.assertFalse(any("old" in m or "docs" in m for _, c, m in self.problems() if c == "unregistered"))

    def test_single_app_audit_skips_unregistered(self):
        self.api.repos["Proj"].append({"id": "r9", "name": "new-service"})
        report = self.run_audit(apps=["dev-01"])
        self.assertEqual(report["counts"]["error"], 0)


class TestJobToken(AuditTestCase):
    def test_job_token_limits_are_explained(self):
        self.api.job_token = True
        self.api.repos["Proj"] = [r for r in self.api.repos["Proj"] if r["name"] == "docs"]
        self.run_audit()
        self.assertProblem("repository", "secret variable COMPLIANCE_PAT")
        self.assertProblem("unregistered", "not checked", "warning")

    def test_pat_preferred_and_undefined_variable_ignored(self):
        import io
        import os
        from contextlib import redirect_stdout
        from unittest import mock
        with mock.patch.dict(os.environ, {"AZURE_DEVOPS_EXT_PAT": "pat", "SYSTEM_ACCESSTOKEN": "job"}), \
                redirect_stdout(io.StringIO()):
            self.assertFalse(audit.make_api("https://dev.azure.com/acme").job_token)
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"AZURE_DEVOPS_EXT_PAT": "$(COMPLIANCE_PAT)", "SYSTEM_ACCESSTOKEN": "job"}), \
                redirect_stdout(out):
            self.assertTrue(audit.make_api("https://dev.azure.com/acme").job_token)
        self.assertIn("COMPLIANCE_PAT is not defined for this run", out.getvalue())


class TestRestApiCalls(unittest.TestCase):
    """Every REST method builds its request (the logic tests use FakeApi, not RestApi)."""

    def setUp(self):
        self.api = audit.RestApi("https://dev.azure.com/acme", "pat", bearer=False)
        self.calls = []

        def fake_call(method, url, body=None):
            self.calls.append((method, url, body))
            return {"value": [], "content": "x", "finalYaml": "y", "records": []}
        self.api._call = fake_call

    def test_all_methods(self):
        import datetime as dt
        import urllib.parse
        self.assertEqual(self.api.file("P", "r1", "/azure-pipelines.yml", "main"), "x")
        self.api.repositories("P")
        self.api.definitions("P", name="n", repository_id="r1")
        self.assertEqual(self.api.preview("P", 3), "y")
        self.api.latest_build("P", 3, "refs/heads/main")
        self.api.timeline("P", 9)
        self.api.policies("P", "r1", "main")
        self.api.commits("P", "r1", "/azure-pipelines.yml", "main", dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc))
        item_url = self.calls[0][1]
        query = urllib.parse.parse_qs(urllib.parse.urlparse(item_url).query)
        self.assertEqual(query["path"], ["/azure-pipelines.yml"])
        self.assertEqual(query["versionDescriptor.version"], ["main"])
        self.assertEqual(self.calls[3][0], "POST")
        self.assertEqual(len(self.calls), 8)


class TestConfig(unittest.TestCase):
    def test_repository_config_loads(self):
        cfg = audit.load_config(ROOT / "policies" / "compliance.yaml")
        self.assertIn("refs/tags/v2", cfg.allowed_refs)

    def test_rest_urls(self):
        api = audit.RestApi("https://dev.azure.com/acme/", "tok", bearer=True)
        self.assertEqual(api.url("My Proj", "git/repositories", {"a": "b", "skip": None}),
                         "https://dev.azure.com/acme/My%20Proj/_apis/git/repositories?a=b&api-version=7.1")
        self.assertEqual(api.auth, "Bearer tok")
        self.assertTrue(audit.RestApi("https://x", "pat", bearer=False).auth.startswith("Basic "))


if __name__ == "__main__":
    unittest.main()
