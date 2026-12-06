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
        self.aces: dict[tuple[str, str], dict[str, tuple[int, int]]] = {}
        self.environments: list[dict] = []
        self.queues: list[dict] = []
        self.groups: list[dict] = []
        self.group_permissions: list[tuple[str, int, list[int]]] = []
        self.queue_permissions: list[tuple[str, int, list[int]]] = []
        self.pools = [{"id": 9, "name": "Azure Pipelines"}, {"id": 12, "name": "ubuntu"}]
        caps = {"docker": "/usr/bin/docker", "git": "/usr/bin/git", "python3": "/usr/bin/python3"}
        self.agents = {12: [{"name": "ubuntu-01", "status": "online", "enabled": True, "systemCapabilities": caps}]}
        self.permissions: list[tuple[str, str, list[int]]] = []
        self.policies: list[dict] = []
        self.prs: list[dict] = []
        self.runs: list[tuple[str, int]] = []
        self.writes = 0
        self.protect = True
        self.job_scope: dict[str, bool] = {}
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
        self.queues.append({"id": 7, "name": "Azure Pipelines", "project": name, "pool": {"id": 9}})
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
            return {"value": [{"descriptor": f"other;{params['filterValue']}", "providerDisplayName": "someone else"},
                              {"descriptor": f"svc;{params['filterValue']}", "providerDisplayName": params["filterValue"]}]}
        path = urllib.parse.unquote(url[len(self.base) + 1:])
        m = re.match(r"^(?:(?P<project>[^/]+)/)?_apis/(?P<rest>.*)$", path)
        project_name, rest = m.group("project"), m.group("rest")
        if project_name is None:
            return self.org_call(method, rest, body, params)
        project = self.projects.get(project_name)
        if not project:
            raise qs.AzureError(404, f"project {project_name}")
        return self.project_call(method, project, rest, body, params)

    def org_call(self, method, rest, body, params):
        if rest == "connectionData":
            return {"authenticatedUser": {"id": "me-id", "providerDisplayName": "Trung"}, "instanceId": "inst"}
        if rest == "process/processes":
            return {"value": [{"id": "agile", "isDefault": True}]}
        if rest == "projects" and method == "POST":
            self._create_project(body["name"])
            return {"id": "op-1"}
        if rest.startswith("operations/"):
            return {"status": "succeeded"}
        if rest.startswith("projects/") and method == "DELETE":
            pid = rest.split("/", 1)[1]
            name = next(n for n, p in self.projects.items() if p["id"] == pid)
            del self.projects[name]
            for rid in [r for r, repo in self.repos.items() if repo["project"]["id"] == pid]:
                del self.repos[rid]
            self.defs = [d for d in self.defs if d["project"] != name]
            return {"id": "op-del"}
        if rest.startswith("projects/"):
            p = self.projects.get(rest.split("/", 1)[1])
            if not p:
                raise qs.AzureError(404, rest)
            return p
        if rest == "distributedtask/variablegroups" and method == "POST":
            g = {**body, "id": 500 + len(self.groups)}
            self.groups.append(g)
            return g
        m = re.match(r"^distributedtask/variablegroups/(\d+)$", rest)
        if m and method == "PUT":
            g = next(x for x in self.groups if x["id"] == int(m.group(1)))
            g.update(body)
            return g
        if m and method == "DELETE":
            self.groups = [x for x in self.groups if x["id"] != int(m.group(1))]
            return {}
        if rest == "distributedtask/pools":
            name = params.get("poolName")
            return {"value": [p for p in self.pools if not name or p["name"] == name]}
        m = re.match(r"^distributedtask/pools/(\d+)/agents$", rest)
        if m:
            return {"value": self.agents.get(int(m.group(1)), [])}
        if rest.startswith("accesscontrolentries/") and method == "DELETE":
            ns = rest.split("/", 1)[1]
            self.aces.get((ns, params["token"]), {}).pop(params["descriptors"], None)
            return True
        if rest.startswith("accesscontrolentries/"):
            self.acl.append(body)
            ns = rest.split("/", 1)[1]
            for e in body["accessControlEntries"]:
                allow, deny = self.aces.setdefault((ns, body["token"]), {}).get(e["descriptor"], (0, 0))
                self.aces[(ns, body["token"])][e["descriptor"]] = (allow | e["allow"], deny | e["deny"])
            return {}
        if rest.startswith("accesscontrollists/"):
            ns = rest.split("/", 1)[1]
            entry = self.aces.get((ns, params["token"]), {}).get(params["descriptors"])
            if not entry:
                return {"value": []}
            return {"value": [{"token": params["token"], "acesDictionary": {
                params["descriptors"]: {"descriptor": params["descriptors"], "allow": entry[0], "deny": entry[1]}}}]}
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
        if rest == "build/generalsettings":
            return {"enforceJobAuthScope": self.job_scope.get(project["name"], True)}
        if rest == "distributedtask/queues" and method == "POST":
            q = {"id": 100 + len(self.queues), "name": body["name"], "project": project["name"], "pool": body["pool"]}
            self.queues.append(q)
            return q
        if rest == "distributedtask/queues":
            return {"value": [q for q in self.queues if q["project"] == project["name"] and q["name"] == params["queueName"]]}
        if rest == "distributedtask/variablegroups":
            return {"value": [g for g in self.groups if g["name"] == params["groupName"] and any(
                r["projectReference"]["name"] == project["name"] for r in g["variableGroupProjectReferences"])]}
        if rest.startswith("pipelines/pipelinepermissions/variablegroup/"):
            self.group_permissions.append((project["name"], int(rest.rsplit("/", 1)[1]), [p["id"] for p in body["pipelines"]]))
            return {}
        if rest.startswith("pipelines/pipelinepermissions/queue/"):
            self.queue_permissions.append((project["name"], int(rest.rsplit("/", 1)[1]), [p["id"] for p in body["pipelines"]]))
            return {}
        m3 = re.match(r"^build/definitions/(\d+)$", rest)
        if m3 and method == "DELETE":
            self.defs = [d for d in self.defs if d["id"] != int(m3.group(1))]
            return {}
        m4 = re.match(r"^policy/configurations/(\d+)$", rest)
        if m4 and method == "DELETE":
            self.policies = [p for p in self.policies if p["id"] != int(m4.group(1))]
            return {}
        if rest == "distributedtask/environments":
            return {"value": [e for e in self.environments if e["project"] == project["name"] and e["name"] == params["name"]]}
        m5 = re.match(r"^distributedtask/environments/(\d+)$", rest)
        if m5 and method == "DELETE":
            self.environments = [e for e in self.environments if e["id"] != int(m5.group(1))]
            return {}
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
            body = {**body, "id": len(self.policies) + 100 + self.n}
            self.n += 1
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
        if sub == "" and method == "DELETE":
            del self.repos[rid]
            return {}
        if sub == "" and method == "PATCH":
            repo["defaultBranch"] = body["defaultBranch"]
            return repo
        if sub == "refs" and method == "GET":
            prefix = "refs/" + params["filter"]
            return {"value": [{"name": n, "objectId": c} for n, c in self.commits[rid].items() if n == prefix]}
        if sub == "refs" and method == "POST":
            for u in body:
                assert self.commits[rid].get(u["name"], qs.ZERO) == u["oldObjectId"], "stale ref update"
                if u["newObjectId"] == qs.ZERO:
                    del self.commits[rid][u["name"]]
                    self.trees[rid].pop(u["name"], None)
                else:
                    self.commits[rid][u["name"]] = u["newObjectId"]
            return {"value": body}
        if sub == "items":
            files = self.trees[rid][f"refs/heads/{params['versionDescriptor.version']}"]
            return {"value": [{"path": "/", "isFolder": True}] +
                    [{"path": p, "objectId": qs.blob_sha(c), "gitObjectType": "blob"} for p, c in files.items()]}
        if sub == "pushes":
            ref = body["refUpdates"][0]
            if self.protect and ref["name"] == "refs/heads/main" and any(
                    p["settings"]["scope"][0]["repositoryId"] == rid for p in self.policies):
                raise qs.AzureError(403, "TF402455: Pushes to this branch are not permitted; you must use a pull request")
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
        m = re.match(r"^pullrequests/(\d+)(/reviewers/(.+))?$", sub)
        if m:
            pr = self.prs[int(m.group(1)) - 1]
            if m.group(3):
                pr["vote"] = body["vote"]
            else:
                pr.update(body)
            return pr
        if sub == "pullrequests":
            if method == "GET":
                src = params.get("searchCriteria.sourceRefName")
                return {"value": [p for p in self.prs if p["repo"] == rid and p["sourceRefName"] == src
                                  and p.get("status", "active") == "active"]}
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
        grants = sorted((a["token"].split(":")[0].split("/")[0], a["accessControlEntries"][0]["descriptor"],
                         a["accessControlEntries"][0]["allow"]) for a in self.fake.acl)
        cwa, sc = f"svc;commercial-web-app Build Service ({ORG})", f"svc;security-centralization Build Service ({ORG})"
        # project-level "View project-level information" + repository Read, for each direction
        self.assertEqual(grants, sorted([("$PROJECT", cwa, qs.PROJECT_VIEW), ("repoV2", cwa, qs.GIT_READ),
                                         ("$PROJECT", sc, qs.PROJECT_VIEW), ("repoV2", sc, qs.GIT_READ)]))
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


class TestJobScope(unittest.TestCase):
    def test_collection_build_service_when_job_scope_not_limited(self):
        fake = FakeAzure(projects=["security-centralization", "commercial-web-app"])
        fake.job_scope["security-centralization"] = False
        cfg = config()
        cfg.queue_runs = cfg.test_pull_requests = False
        self.assertEqual(run(fake, cfg=cfg)[0], 0)
        who = {(a["token"].split("/")[0], a["accessControlEntries"][0]["descriptor"]) for a in fake.acl}
        self.assertIn(("repoV2", f"svc;Project Collection Build Service ({ORG})"), who)
        self.assertNotIn(("repoV2", f"svc;security-centralization Build Service ({ORG})"), who)
        self.assertIn(("repoV2", f"svc;commercial-web-app Build Service ({ORG})"), who)


class TestSelfHostedPool(unittest.TestCase):
    def cfg(self, pool="ubuntu", agent="ubuntu-01"):
        cfg = config()
        cfg.agent_pool, cfg.agent_name = pool, agent
        cfg.queue_runs = False
        return cfg

    def test_pool_everywhere(self):
        fake = FakeAzure(projects=["security-centralization", "commercial-web-app"])
        code, out, q = run(fake, cfg=self.cfg())
        self.assertEqual(code, 0, out)
        self.assertEqual(q.warnings, [])
        want = {"name": "ubuntu", "demands": ["Agent.Name -equals ubuntu-01"]}
        files = fake.files("security-centralization", "security-centralization")
        self.assertEqual(yaml.safe_load(files["/apps/registry.yaml"])["defaults"]["pool"], want)
        self.assertEqual(yaml.safe_load(files["/pipelines/selftest.yml"])["pool"], want)
        self.assertEqual(yaml.safe_load(files["/apps/app-01/security-pr.yml"])["extends"]["parameters"]["pool"], want)
        self.assertIn(b"name: ubuntu", files["/modules/source-scan-job.yml"])
        app1 = yaml.safe_load(fake.files("commercial-web-app", "app-01")["/azure-pipelines.yml"])
        self.assertEqual(app1["extends"]["parameters"]["buildStages"][0]["jobs"][0]["pool"], want)
        # the pool was added to both projects and the pipelines may use it
        ubuntu_queues = {q["project"]: q["id"] for q in fake.queues if q["name"] == "ubuntu"}
        self.assertEqual(set(ubuntu_queues), {"security-centralization", "commercial-web-app"})
        self.assertEqual({p for p, _, _ in fake.queue_permissions}, set(ubuntu_queues))
        self.assertEqual(sum(len(ids) for _, _, ids in fake.queue_permissions), 8)
        self.assertTrue(all(d["queue"]["id"] in ubuntu_queues.values() for d in fake.defs))
        self.assertIn("pool ubuntu (id 12): agent ubuntu-01, 1 online", out)

    def test_unknown_pool_lists_existing_ones(self):
        fake = FakeAzure(projects=["security-centralization", "commercial-web-app"])
        with self.assertRaisesRegex(qs.AzureError, "pools: Azure Pipelines, ubuntu"):
            run(fake, cfg=self.cfg(pool="ubuntu-01", agent=None))

    def test_unknown_agent_lists_agents(self):
        fake = FakeAzure(projects=["security-centralization", "commercial-web-app"])
        with self.assertRaisesRegex(qs.AzureError, "agents: ubuntu-01"):
            run(fake, cfg=self.cfg(agent="ubuntu-02"))

    def test_offline_agent_and_missing_tools_are_warned(self):
        fake = FakeAzure(projects=["security-centralization", "commercial-web-app"])
        fake.agents[12][0].update(status="offline", systemCapabilities={"git": "/usr/bin/git"})
        code, out, q = run(fake, cfg=self.cfg())
        self.assertEqual(code, 0, out)
        self.assertTrue(any("no online agent" in w for w in q.warnings))
        self.assertTrue(any("docker, python3 not in its capabilities" in w for w in q.warnings))

    def test_config_file_block(self):
        cfg = qs.load_config(ROOT / "quickstart" / "azure-demo.yaml")
        self.assertEqual(cfg.pool, {"name": "ubuntu", "demands": ["Agent.Name -equals ubuntu-01"]})


class TestDefectDojo(unittest.TestCase):
    def run_with_dojo(self, fake, apply=True):
        cfg = config()
        cfg.queue_runs = cfg.test_pull_requests = False
        cfg.defectdojo_url = "http://192.168.1.50:8080"
        lines = []
        q = qs.Quickstart(cfg, fake, apply, out=lines.append, sleep=lambda s: None)
        q.check_defectdojo = lambda: "dd-key"
        return q.run(), "\n".join(lines), cfg

    def test_registry_and_variable_groups(self):
        fake = FakeAzure(projects=["security-centralization", "commercial-web-app"])
        code, out, cfg = self.run_with_dojo(fake)
        self.assertEqual(code, 0, out)
        registry = yaml.safe_load(fake.files("security-centralization", "security-centralization")["/apps/registry.yaml"])
        self.assertEqual(registry["defectdojo"]["url"], "http://192.168.1.50:8080")
        self.assertTrue(registry["defectdojo"]["enabled"])
        generated = fake.files("security-centralization", "security-centralization")["/modules/generated/defectdojo-variables.yml"]
        self.assertIn(b"group: cisd-defectdojo", generated)
        self.assertEqual(sorted(g["variableGroupProjectReferences"][0]["projectReference"]["name"] for g in fake.groups),
                         ["commercial-web-app", "security-centralization"])
        secret = fake.groups[0]["variables"]["DEFECTDOJO_API_KEY"]
        self.assertEqual(secret, {"value": "dd-key", "isSecret": True})
        self.assertEqual({p for p, _, _ in fake.group_permissions}, {"commercial-web-app", "security-centralization"})
        # destroy removes them
        lines = []
        c = qs.Cleanup(cfg, fake, True, out=lines.append, sleep=lambda s: None, confirm=lambda org: True)
        self.assertEqual(c.run(), 0, "\n".join(lines))
        self.assertEqual(fake.groups, [])

    def test_foreign_group_is_kept_on_destroy(self):
        fake = FakeAzure(projects=["security-centralization", "commercial-web-app"])
        code, out, cfg = self.run_with_dojo(fake)
        fake.groups[0]["description"] = "made by someone else"
        lines = []
        qs.Cleanup(cfg, fake, True, out=lines.append, sleep=lambda s: None, confirm=lambda org: True).run()
        self.assertEqual(len(fake.groups), 1)
        self.assertIn("not created by the quickstart - kept", "\n".join(lines))


class TestProtectedBranch(unittest.TestCase):
    def test_rerun_after_a_change_goes_through_an_auto_completing_pr(self):
        fake = FakeAzure()
        cfg = config()
        cfg.queue_runs = False
        self.assertEqual(run(fake, cfg=cfg)[0], 0)
        original = qs.app_pipeline
        try:
            qs.app_pipeline = lambda c, a: original(c, a) + "# changed\n"
            code, out, q = run(fake, cfg=config())
        finally:
            qs.app_pipeline = original
        self.assertEqual(code, 0, out)
        self.assertIn("protected by branch policies", out)
        update = [p for p in fake.prs if p["sourceRefName"] == f"refs/heads/{qs.UPDATE_BRANCH}"]
        self.assertEqual(len(update), 2)
        self.assertTrue(all(p["vote"] == 10 and p["autoCompleteSetBy"]["id"] == "me-id" for p in update))
        branch = fake.files("commercial-web-app", "app-01", qs.UPDATE_BRANCH)
        self.assertTrue(branch["/azure-pipelines.yml"].endswith(b"# changed\n"))
        self.assertNotIn(b"# changed", fake.files("commercial-web-app", "app-01")["/azure-pipelines.yml"])
        self.assertIn("runs by itself (CI trigger) when its update PR is merged", out)
        names = {d["name"]: d["id"] for d in fake.defs}
        queued = {i for _, i in fake.runs}
        self.assertNotIn(names["app-01"], queued)
        self.assertIn(names["sec-app-01-full"], queued)


class TestDestroy(unittest.TestCase):
    def setup_org(self, projects=(), state_path=None):
        fake = FakeAzure(projects=projects)
        cfg = config()
        cfg.queue_runs = False
        state = qs.State(state_path)
        lines = []
        self.assertEqual(qs.Quickstart(cfg, fake, True, out=lines.append, sleep=lambda s: None, state=state).run(), 0)
        fake.environments.append({"id": 1, "name": "app-01-dev", "project": "commercial-web-app"})
        fake.environments.append({"id": 2, "name": "prod", "project": "commercial-web-app"})
        return fake, cfg, state

    def destroy(self, fake, cfg, state, apply=True, confirm=lambda org: True, **kw):
        lines = []
        c = qs.Cleanup(cfg, fake, apply, out=lines.append, sleep=lambda s: None, state=state, confirm=confirm, **kw)
        return c.run(), "\n".join(lines), c

    def test_preview_deletes_nothing(self):
        fake, cfg, state = self.setup_org(projects=["security-centralization", "commercial-web-app"])
        writes = fake.writes
        code, out, _ = self.destroy(fake, cfg, state, apply=False)
        self.assertEqual(code, 0, out)
        self.assertEqual(fake.writes, writes)
        self.assertIn("Would delete", out)
        self.assertIn("pipeline commercial-web-app/sec-app-01-pr", out)

    def test_destroy_keeps_pre_existing_projects_and_repos(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            sp = Path(d) / ".quickstart-state.json"
            fake, cfg, state = self.setup_org(projects=["security-centralization", "commercial-web-app"], state_path=sp)
            # app-01 / app-02 repos were created by the quickstart, the projects existed
            self.assertEqual(sorted(qs.State(sp).repos), ["commercial-web-app/app-01", "security-centralization/app-02"])
            code, out, c = self.destroy(fake, cfg, state)
            self.assertEqual(code, 0, out)
            self.assertEqual(fake.defs, [])
            self.assertEqual(fake.policies, [])
            self.assertTrue(all(p["status"] == "abandoned" for p in fake.prs))
            self.assertEqual([e["name"] for e in fake.environments], ["prod"])          # only the demo one
            self.assertTrue(all(not v for v in fake.aces.values()))                   # permissions removed
            self.assertEqual(set(fake.projects), {"security-centralization", "commercial-web-app"})
            self.assertIsNotNone(fake.repo_by_name("security-centralization", "security-centralization"))
            self.assertIsNone(fake.repo_by_name("commercial-web-app", "app-01"))       # created -> deleted
            sec = fake.repo_by_name("security-centralization", "security-centralization")
            self.assertNotIn("refs/tags/v2", fake.commits[sec["id"]])
            self.assertFalse(sp.exists())                                             # state emptied
            self.assertIn("kept: project(s)", out)
            # second destroy: nothing left
            code, out, _ = self.destroy(fake, cfg, qs.State(sp))
            self.assertIn("Nothing to delete", out)

    def test_created_projects_are_deleted(self):
        fake, cfg, state = self.setup_org()          # quickstart created both projects
        self.assertEqual(sorted(state.projects), ["commercial-web-app", "security-centralization"])
        code, out, _ = self.destroy(fake, cfg, state)
        self.assertEqual(code, 0, out)
        self.assertEqual(fake.projects, {})
        self.assertIn("PROJECT security-centralization", out)

    def test_flags_extend_to_pre_existing(self):
        fake, cfg, state = self.setup_org(projects=["security-centralization", "commercial-web-app"])
        state.repos.clear()
        code, out, _ = self.destroy(fake, cfg, state, delete_repos=True)
        self.assertEqual(code, 0, out)
        self.assertIsNone(fake.repo_by_name("security-centralization", "app-02"))
        code, out, _ = self.destroy(fake, cfg, state, delete_projects=True)
        self.assertEqual(fake.projects, {})

    def test_cancelled_confirmation_deletes_nothing(self):
        fake, cfg, state = self.setup_org(projects=["security-centralization", "commercial-web-app"])
        writes = fake.writes
        code, out, _ = self.destroy(fake, cfg, state, confirm=lambda org: False)
        self.assertEqual(code, 1)
        self.assertEqual(fake.writes, writes)

    def test_foreign_pipeline_with_same_name_is_kept(self):
        fake, cfg, state = self.setup_org(projects=["security-centralization", "commercial-web-app"])
        foreign = next(d for d in fake.defs if d["name"] == "app-01")
        foreign["process"] = {"type": 2, "yamlFilename": "/build/other.yml"}
        code, out, c = self.destroy(fake, cfg, state)
        self.assertEqual([d["name"] for d in fake.defs], ["app-01"])
        self.assertIn("not created by the quickstart - kept", out)

    def test_extra_permissions_are_kept(self):
        fake, cfg, state = self.setup_org(projects=["security-centralization", "commercial-web-app"])
        key = next(k for k in fake.aces if k[0] == qs.GIT_NAMESPACE)
        descriptor = next(iter(fake.aces[key]))
        fake.aces[key][descriptor] = (qs.GIT_READ | 4, 0)          # someone also granted Contribute
        code, out, _ = self.destroy(fake, cfg, state)
        self.assertEqual(fake.aces[key][descriptor], (qs.GIT_READ | 4, 0))
        self.assertIn("has other permissions", out)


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
