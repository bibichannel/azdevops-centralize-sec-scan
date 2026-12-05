"""Tests for scripts/quickstart_azure.py against an in-memory fake of the Azure DevOps REST API."""
from __future__ import annotations

import base64
import re
import sys
import unittest
import urllib.parse
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import compliance_audit as audit  # noqa: E402
import generate_pipelines as gen  # noqa: E402
import quickstart_azure as qs  # noqa: E402

ORG = "trunglk150901"
SEC_URL = f"https://{ORG}@dev.azure.com/{ORG}/security-centralization/_git/security-centralization"
APP1_URL = f"https://{ORG}@dev.azure.com/{ORG}/commercial-web-app/_git/app-01"
APP2_URL = f"https://{ORG}@dev.azure.com/{ORG}/security-centralization/_git/app-02"


def config() -> qs.Config:
    return qs.Config(security=qs.parse_repo_url(SEC_URL), tag="v2", apps=[
        qs.AppSpec("app-01", qs.parse_repo_url(APP1_URL), image=True),
        qs.AppSpec("app-02", qs.parse_repo_url(APP2_URL), image=False),
    ])


class FakeAzure:
    """Just enough of Azure DevOps for the quickstart flow."""

    def __init__(self, projects=()):
        self.base = f"https://dev.azure.com/{ORG}"
        self.vssps = f"https://vssps.dev.azure.com/{ORG}"
        self.n = 0
        self.projects: dict[str, dict] = {}
        self.repos: dict[str, dict] = {}          # id -> repo
        self.trees: dict[str, dict[str, dict[str, bytes]]] = {}   # repo id -> ref -> files
        self.commits: dict[str, dict[str, str]] = {}               # repo id -> ref -> commit
        self.defs: list[dict] = []
        self.acl: list[dict] = []
        self.permissions: list[tuple[str, str, list[int]]] = []
        self.policies: list[dict] = []
        self.prs: list[dict] = []
        self.runs: list[tuple[str, int]] = []
        self.writes = 0
        for p in projects:
            self._create_project(p)

    org = qs.Client.org
    proj = qs.Client.proj

    def _id(self, prefix):
        self.n += 1
        return f"{prefix}-{self.n}"

    def _create_project(self, name):
        project = {"id": self._id("proj"), "name": name}
        self.projects[name] = project
        self._create_repo(project, name)         # Azure creates a default repo named like the project
        return project

    def _create_repo(self, project, name):
        repo = {"id": self._id("repo"), "name": name, "project": project,
                "remoteUrl": f"{self.base}/{project['name']}/_git/{name}"}
        self.repos[repo["id"]] = repo
        self.trees[repo["id"]] = {}
        self.commits[repo["id"]] = {}
        return repo

    def repo_by_name(self, project, name):
        return next((r for r in self.repos.values() if r["project"]["name"] == project and r["name"] == name), None)

    def files(self, project, repo, branch="main"):
        return self.trees[self.repo_by_name(project, repo)["id"]].get(f"refs/heads/{branch}", {})

    # -------------------------------------------------------------- dispatch
    def call(self, method, url, body=None, api=qs.API, params=None, content_type=None):
        params = params or {}
        if method != "GET":
            self.writes += 1
        if url.startswith(self.vssps):
            return {"value": [{"descriptor": f"svc;{params['filterValue']}"}]}
        path = urllib.parse.unquote(url[len(self.base) + 1:])
        m = re.match(r"^(?:(?P<project>[^/]+)/)?_apis/(?P<rest>.*)$", path)
        project_name, rest = m.group("project"), m.group("rest")
        if project_name is None:
            return self.org_call(method, rest, body)
        project = self.projects.get(project_name)
        if not project:
            raise qs.AzureError(404, f"project {project_name}")
        return self.project_call(method, project, rest, body, params)

    def org_call(self, method, rest, body):
        if rest == "connectionData":
            return {"authenticatedUser": {"id": "me-id", "providerDisplayName": "Trung"}, "instanceId": "inst"}
        if rest == "process/processes":
            return {"value": [{"id": "agile", "isDefault": True}]}
        if rest == "projects" and method == "POST":
            self._create_project(body["name"])
            return {"id": "op-1"}
        if rest.startswith("operations/"):
            return {"status": "succeeded"}
        if rest.startswith("projects/"):
            p = self.projects.get(rest.split("/", 1)[1])
            if not p:
                raise qs.AzureError(404, rest)
            return p
        if rest.startswith("accesscontrolentries/"):
            self.acl.append(body)
            return {}
        raise AssertionError(f"unexpected org call {method} {rest}")

    def project_call(self, method, project, rest, body, params):
        m = re.match(r"^git/repositories/(?P<repo>[^/]+)(?:/(?P<sub>.*))?$", rest)
        if rest == "git/repositories" and method == "POST":
            return self._create_repo(project, body["name"])
        if m:
            repo = self.repos.get(m.group("repo")) or self.repo_by_name(project["name"], m.group("repo"))
            if not repo:
                raise qs.AzureError(404, rest)
            return self.repo_call(method, repo, m.group("sub") or "", body, params)
        if rest == "distributedtask/queues":
            return {"value": [{"id": 7, "name": "Azure Pipelines"}]}
        if rest == "build/definitions":
            if method == "GET":
                return {"value": [d for d in self.defs if d["project"] == project["name"] and d["name"] == params["name"]]}
            d = {**body, "id": len(self.defs) + 1, "project": project["name"]}
            self.defs.append(d)
            return dict(d)
        if rest.startswith("pipelines/pipelinepermissions/repository/"):
            self.permissions.append((project["name"], rest.rsplit("/", 1)[1], [p["id"] for p in body["pipelines"]]))
            return {}
        if rest == "git/policy/configurations":
            return {"value": [p for p in self.policies if p["settings"]["scope"][0]["repositoryId"] == params["repositoryId"]]}
        if rest == "policy/configurations":
            self.policies.append(body)
            return body
        m2 = re.match(r"^pipelines/(\d+)/runs$", rest)
        if m2:
            self.runs.append((project["name"], int(m2.group(1))))
            return {"id": 1}
        raise AssertionError(f"unexpected project call {method} {rest}")

    def repo_call(self, method, repo, sub, body, params):
        rid = repo["id"]
        if sub == "" and method == "GET":
            return repo
        if sub == "" and method == "PATCH":
            repo["defaultBranch"] = body["defaultBranch"]
            return repo
        if sub == "refs" and method == "GET":
            prefix = "refs/" + params["filter"]
            return {"value": [{"name": n, "objectId": c} for n, c in self.commits[rid].items() if n == prefix]}
        if sub == "refs" and method == "POST":
            for u in body:
                assert self.commits[rid].get(u["name"], qs.ZERO) == u["oldObjectId"], "stale ref update"
                self.commits[rid][u["name"]] = u["newObjectId"]
            return {"value": body}
        if sub == "items":
            files = self.trees[rid][f"refs/heads/{params['versionDescriptor.version']}"]
            return {"value": [{"path": "/", "isFolder": True}] +
                    [{"path": p, "objectId": qs.blob_sha(c), "gitObjectType": "blob"} for p, c in files.items()]}
        if sub == "pushes":
            ref = body["refUpdates"][0]
            assert self.commits[rid].get(ref["name"], qs.ZERO) == ref["oldObjectId"], "stale push"
            commit = body["commits"][0]
            parent_ref = ref["name"] if ref["oldObjectId"] != qs.ZERO else None
            if commit.get("parents"):
                parent_ref = next(n for n, c in self.commits[rid].items() if c == commit["parents"][0])
            files = dict(self.trees[rid].get(parent_ref, {})) if parent_ref else {}
            for ch in commit["changes"]:
                path = ch["item"]["path"]
                if ch["changeType"] == "delete":
                    assert path in files
                    del files[path]
                else:
                    assert (ch["changeType"] == "edit") == (path in files), f"{ch['changeType']} {path}"
                    files[path] = base64.b64decode(ch["newContent"]["content"])
            self.trees[rid][ref["name"]] = files
            cid = f"{self.n:040d}"
            self.n += 1
            self.commits[rid][ref["name"]] = cid
            return {"commits": [{"commitId": cid}]}
        if sub == "pullrequests":
            if method == "GET":
                return {"value": [p for p in self.prs if p["repo"] == rid]}
            pr = {**body, "repo": rid, "pullRequestId": len(self.prs) + 1}
            self.prs.append(pr)
            return pr
        raise AssertionError(f"unexpected repo call {method} {sub}")


def run(fake, apply=True, cfg=None):
    lines = []
    q = qs.Quickstart(cfg or config(), fake, apply, out=lines.append, sleep=lambda s: None)
    code = q.run()
    return code, "\n".join(lines), q


class TestConfig(unittest.TestCase):
    def test_parse_user_urls(self):
        ref = qs.parse_repo_url(APP1_URL)
        self.assertEqual((ref.org, ref.project, ref.repo), (ORG, "commercial-web-app", "app-01"))
        self.assertEqual(qs.parse_repo_url("https://acme.visualstudio.com/My%20Proj/_git/r").path, "My Proj/r")
        for bad in ("https://dev.azure.com/org/proj", "https://github.com/a/_git/b", "https://dev.azure.com/o/p/_git/r/x"):
            with self.subTest(bad), self.assertRaises(ValueError):
                qs.parse_repo_url(bad)

    def test_repository_config_file(self):
        cfg = qs.load_config(ROOT / "quickstart" / "azure-demo.yaml")
        self.assertEqual(cfg.org, ORG)
        self.assertEqual(cfg.projects, ["security-centralization", "commercial-web-app"])
        self.assertEqual([(a.name, a.image) for a in cfg.apps], [("app-01", True), ("app-02", False)])

    def test_app_pipeline_satisfies_the_compliance_audit(self):
        cfg = config()
        security = gen.SecurityRepo(cfg.security.project, cfg.security.repo, "refs/tags/v2")
        ccfg = audit.load_config(ROOT / "policies" / "compliance.yaml")
        ccfg.allowed_refs = ["refs/tags/v2"]
        for app in cfg.apps:
            reg_app = gen.App(name=app.name, repository=app.ref.repo, project=app.ref.project, default_branch="main",
                              pipeline="envelope", ci_branches=["main"], tools=[], pool={}, timeout_minutes=30,
                              full_scan_cron="0 0 * * 0")
            with self.subTest(app.name):
                self.assertEqual(audit.check_pipeline_file(qs.app_pipeline(cfg, app), reg_app, security, ccfg), [])
                data = yaml.safe_load(qs.app_pipeline(cfg, app))
                self.assertEqual("imageArtifact" in data["extends"]["parameters"], app.image)

    def test_compute_changes(self):
        remote = {"/a": qs.blob_sha(b"same"), "/b": qs.blob_sha(b"old"), "/gone": "x"}
        changes = qs.compute_changes({"/a": b"same", "/b": b"new", "/c": b"c"}, remote, delete_others=True)
        self.assertEqual([(c["changeType"], c["item"]["path"]) for c in changes],
                         [("edit", "/b"), ("add", "/c"), ("delete", "/gone")])
        self.assertEqual(len(qs.compute_changes({"/a": b"same"}, remote, delete_others=False)), 0)

    def test_read_tree_normalises_line_endings(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "run.sh").write_bytes(b"echo a\r\necho b\r\n")
            (Path(d) / "img.bin").write_bytes(b"\0\r\n")
            (Path(d) / "__pycache__").mkdir()
            (Path(d) / "__pycache__" / "x.pyc").write_bytes(b"x")
            files = qs.read_tree(Path(d))
        self.assertEqual(files, {"/run.sh": b"echo a\necho b\n", "/img.bin": b"\0\r\n"})

    def test_fake_token_is_stable_and_well_formed(self):
        token = qs.fake_token("x")
        self.assertRegex(token, r"^ghp_[A-Za-z0-9]{36}$")
        self.assertEqual(token, qs.fake_token("x"))


class TestFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fake = FakeAzure()                       # nothing exists yet
        cls.code, cls.output, cls.q = run(cls.fake)

    def test_success(self):
        self.assertEqual(self.code, 0, self.output)
        self.assertEqual(self.q.warnings, [])

    def test_projects_and_repos_created(self):
        self.assertEqual(set(self.fake.projects), {"security-centralization", "commercial-web-app"})
        for project, repo in (("security-centralization", "app-02"), ("commercial-web-app", "app-01")):
            self.assertIsNotNone(self.fake.repo_by_name(project, repo))

    def test_security_repo_configured_for_the_demo(self):
        files = self.fake.files("security-centralization", "security-centralization")
        registry = yaml.safe_load(files["/apps/registry.yaml"])
        self.assertEqual(registry["security"], {"project": "security-centralization",
                                                "repository": "security-centralization", "envelope_ref": "refs/tags/v2"})
        self.assertEqual([a["name"] for a in registry["apps"]], ["app-01", "app-02"])
        self.assertEqual(registry["apps"][0]["project"], "commercial-web-app")
        for f in ("/apps/app-01/security-pr.yml", "/apps/app-02/security-full.yml", "/templates/envelope.yml",
                  "/modules/generated/source-tools.yml"):
            self.assertIn(f, files)
        self.assertFalse(any(p.startswith(("/apps/dev-", "/policies/repos/dev-")) for p in files))
        self.assertFalse(any("__pycache__" in p for p in files))
        repo = self.fake.repo_by_name("security-centralization", "security-centralization")
        self.assertEqual(self.fake.commits[repo["id"]]["refs/tags/v2"], self.fake.commits[repo["id"]]["refs/heads/main"])

    def test_app_repos(self):
        app1 = self.fake.files("commercial-web-app", "app-01")
        app2 = self.fake.files("security-centralization", "app-02")
        self.assertIn("/Dockerfile", app1)
        self.assertNotIn("/Dockerfile", app2)
        self.assertIn(b"templates/envelope.yml@security", app2["/azure-pipelines.yml"])
        test = self.fake.files("commercial-web-app", "app-01", qs.TEST_BRANCH)
        self.assertIn("/azure-pipelines.yml", test)          # branched from main
        self.assertIn(b"ghp_", test["/settings.py"])
        self.assertIn(b"PyYAML==5.3", test["/requirements.txt"])

    def test_pipelines_in_the_right_projects(self):
        where = {d["name"]: (d["project"], d["repository"]["name"], d["process"]["yamlFilename"]) for d in self.fake.defs}
        self.assertEqual(where["sec-app-01-pr"], ("commercial-web-app", "security-centralization", "/apps/app-01/security-pr.yml"))
        self.assertEqual(where["sec-app-01-full"][0], "security-centralization")
        self.assertEqual(where["app-01"], ("commercial-web-app", "app-01", "/azure-pipelines.yml"))
        self.assertEqual(where["app-02"][0], "security-centralization")
        self.assertIn("cisd-security-selftest", where)
        self.assertEqual(len(self.fake.defs), 8)

    def test_permissions(self):
        grants = sorted(a["accessControlEntries"][0]["descriptor"] for a in self.fake.acl)
        self.assertEqual(grants, [f"svc;commercial-web-app Build Service ({ORG})",
                                  f"svc;security-centralization Build Service ({ORG})"])
        self.assertTrue(all(a["accessControlEntries"][0]["allow"] == qs.GIT_READ for a in self.fake.acl))
        self.assertGreaterEqual(len(self.fake.permissions), 4)

    def test_policies_prs_and_runs(self):
        types = sorted(p["type"]["id"] for p in self.fake.policies)
        self.assertEqual(types, sorted([qs.BUILD_POLICY, qs.REVIEWER_POLICY] * 2))
        reviewer = next(p for p in self.fake.policies if p["type"]["id"] == qs.REVIEWER_POLICY)
        self.assertEqual(reviewer["settings"]["requiredReviewerIds"], ["me-id"])
        self.assertEqual(len(self.fake.prs), 2)
        self.assertEqual(len(self.fake.runs), 5)
        self.assertIn("pullrequest/1", self.output)

    def test_second_run_changes_nothing(self):
        before = (len(self.fake.defs), len(self.fake.policies), len(self.fake.prs))
        writes = self.fake.writes
        cfg = config()
        cfg.queue_runs = False
        code, out, q = run(self.fake, cfg=cfg)
        self.assertEqual(code, 0, out)
        self.assertEqual((len(self.fake.defs), len(self.fake.policies), len(self.fake.prs)), before)
        # only idempotent writes remain: ACL merge + pipeline permissions
        self.assertNotIn("push", "\n".join(l for l in out.splitlines() if l.startswith("  + ")))
        self.assertLess(self.fake.writes - writes, 12)


class TestPreview(unittest.TestCase):
    def test_preview_writes_nothing(self):
        fake = FakeAzure(projects=["security-centralization"])
        code, out, _ = run(fake, apply=False)
        self.assertEqual(code, 0, out)
        self.assertEqual(fake.writes, 0)
        self.assertIn("would create project commercial-web-app", out)
        self.assertIn("would push", out)


if __name__ == "__main__":
    unittest.main()
