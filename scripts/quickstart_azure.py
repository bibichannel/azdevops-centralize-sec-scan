#!/usr/bin/env python3
"""Quick start: set up a complete TEST environment on Azure DevOps in one command.

Works on macOS, Windows and Linux with Python >= 3.10 + PyYAML only: no git,
no az CLI. Everything goes through the Azure DevOps REST API with a PAT.

    python scripts/quickstart_azure.py --config quickstart/azure-demo.yaml            # preview (read-only)
    python scripts/quickstart_azure.py --config quickstart/azure-demo.yaml --apply    # do it
    (Windows: py scripts\\quickstart_azure.py ...)

The PAT is read from AZURE_DEVOPS_EXT_PAT or asked for (input hidden).
Use a short-lived PAT of a TEST organisation with "Full access", or at least:
Code (Read, write & manage), Build (Read & execute), Project and Team (Read,
write & manage), Identity (Read), Security (Manage), Environment (Read & manage).

What --apply does (idempotent: run it again after a fix, existing things are reused):
   1. projects and repositories: created when missing
   2. security repo: this repository, with apps/registry.yaml and
      policies/compliance.yaml rewritten for the configured apps and the
      generated files regenerated, pushed to main; tag (default v2) on that commit
   3. app repos: clean demo app (examples/quickstart-app) + azure-pipelines.yml
      extending the envelope, pushed to main
   4. pipelines: sec-<app>-pr (app project), sec-<app>-full + selftest +
      compliance (security project), and each app's own pipeline
   5. cross-project Read for the build services + pipeline permissions
      (no "Permit" clicks on the first run)
   6. branch policies on each app's main: Required Build Validation
      sec-<app>-pr and required reviewer (you) on /azure-pipelines.yml
   7. branch test/security-gate with deliberately vulnerable code
      (examples/dev-01-smoke + a FAKE token) and a pull request per app
   8. queues the app pipelines, the full scans and the selftest

Then open the links printed at the end. This is for a TEST organisation: the
security repo content is replaced by the demo configuration on every run.
"""
from __future__ import annotations

import argparse
import base64
import dataclasses
import getpass
import hashlib
import json
import os
import random
import shutil
import string
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

import yaml

ROOT = Path(__file__).resolve().parents[1]
ZERO = "0" * 40
API = "7.1"
PREVIEW = "7.1-preview.1"
BUILD_POLICY = "0609b952-1397-4640-95ec-e00a01b2c241"
REVIEWER_POLICY = "fd2167ab-b0be-447a-8ec8-39368250530e"
GIT_NAMESPACE = "2e9eb7ed-3c0a-47d4-87c1-0ffdd275fd87"
GIT_READ = 2
TEST_BRANCH = "test/security-gate"
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", "venv", "compliance-report", ".idea", ".vscode"}
SKIP_FILES = {".DS_Store", "Thumbs.db"}


class AzureError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
@dataclasses.dataclass
class RepoRef:
    org: str
    project: str
    repo: str

    @property
    def org_url(self) -> str:
        return f"https://dev.azure.com/{self.org}"

    @property
    def path(self) -> str:
        return f"{self.project}/{self.repo}"


@dataclasses.dataclass
class AppSpec:
    name: str
    ref: RepoRef
    image: bool


@dataclasses.dataclass
class Config:
    security: RepoRef
    tag: str
    apps: list[AppSpec]
    test_pull_requests: bool = True
    queue_runs: bool = True

    @property
    def org(self) -> str:
        return self.security.org

    @property
    def projects(self) -> list[str]:
        out = [self.security.project]
        out += [a.ref.project for a in self.apps if a.ref.project not in out]
        return out


def parse_repo_url(url: str) -> RepoRef:
    """https://[user@]dev.azure.com/<org>/<project>/_git/<repo> (or <org>.visualstudio.com)."""
    parsed = urllib.parse.urlparse(url.strip())
    host = parsed.hostname or ""
    parts = [urllib.parse.unquote(p) for p in parsed.path.strip("/").split("/") if p]
    if "_git" not in parts:
        raise ValueError(f"not an Azure Repos URL (missing /_git/): {url}")
    i = parts.index("_git")
    if host == "dev.azure.com":
        if i != 2:
            raise ValueError(f"expected https://dev.azure.com/<org>/<project>/_git/<repo>: {url}")
        org, project = parts[0], parts[1]
    elif host.endswith(".visualstudio.com"):
        org, project = host.split(".")[0], parts[i - 1]
    else:
        raise ValueError(f"unsupported host {host!r} in {url}")
    if len(parts) != i + 2:
        raise ValueError(f"expected exactly one repository name after /_git/: {url}")
    return RepoRef(org=org, project=project, repo=parts[i + 1])


def load_config(path: Path) -> Config:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    security = parse_repo_url(str(raw.get("security_repo") or ""))
    apps = []
    for entry in raw.get("apps") or []:
        ref = parse_repo_url(str(entry.get("repo") or ""))
        if ref.org != security.org:
            raise ValueError(f"{ref.path}: every repository must be in organisation {security.org}")
        name = str(entry.get("name") or ref.repo)
        apps.append(AppSpec(name=name, ref=ref, image=bool(entry.get("image", False))))
    if not apps:
        raise ValueError(f"{path}: 'apps' must list at least one repository")
    if len({a.name for a in apps}) != len(apps):
        raise ValueError(f"{path}: app names must be unique")
    opts = raw.get("options") or {}
    return Config(security=security, tag=str(raw.get("envelope_tag") or "v2"), apps=apps,
                  test_pull_requests=bool(opts.get("test_pull_requests", True)),
                  queue_runs=bool(opts.get("queue_runs", True)))


# --------------------------------------------------------------------------- #
# Content
# --------------------------------------------------------------------------- #
def read_tree(base: Path) -> dict[str, bytes]:
    files = {}
    for path in sorted(base.rglob("*")):
        rel = path.relative_to(base)
        if any(p in SKIP_DIRS for p in rel.parts) or path.name in SKIP_FILES or not path.is_file():
            continue
        content = path.read_bytes()
        if b"\0" not in content:
            # a Windows checkout may have CRLF; the agents are Linux (bash, tool.env)
            content = content.replace(b"\r\n", b"\n")
        files["/" + rel.as_posix()] = content
    return files


def demo_registry(cfg: Config, original: str) -> str:
    """apps/registry.yaml for the demo: original header comments + new content."""
    header = original.split("\nversion:", 1)[0] if "\nversion:" in original else ""
    data = yaml.safe_load(original) or {}
    defaults = data.get("defaults") or {}
    defaults["project"] = cfg.security.project
    defaults["pipeline"] = "envelope"
    body = {
        "version": data.get("version", 2),
        "security": {"project": cfg.security.project, "repository": cfg.security.repo,
                     "envelope_ref": f"refs/tags/{cfg.tag}"},
        "defaults": defaults,
        "apps": [
            {"name": a.name,
             **({"repository": a.ref.repo} if a.ref.repo != a.name else {}),
             **({"project": a.ref.project} if a.ref.project != cfg.security.project else {}),
             **({"image": {"required": True}} if a.image else {})}
            for a in cfg.apps
        ],
    }
    note = "\n# Rewritten by scripts/quickstart_azure.py for the test organisation.\n"
    return header.rstrip("\n") + note + yaml.safe_dump(body, sort_keys=False)


def demo_compliance(cfg: Config, original: str) -> str:
    data = yaml.safe_load(original) or {}
    data["projects"] = cfg.projects
    data["ignore_repos"] = [cfg.security.path]
    data["allowed_envelope_refs"] = [f"refs/tags/{cfg.tag}"]
    return "# Rewritten by scripts/quickstart_azure.py for the test organisation.\n" + \
        yaml.safe_dump(data, sort_keys=False)


def build_security_tree(cfg: Config) -> dict[str, bytes]:
    """This repository, configured for the demo apps, with generated files regenerated."""
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "repo"
        shutil.copytree(ROOT, stage, ignore=shutil.ignore_patterns(*SKIP_DIRS, *SKIP_FILES))
        names = {a.name for a in cfg.apps}
        for folder in ("policies/repos", "policies/exceptions"):
            for f in (stage / folder).glob("*.yaml"):
                if f.stem not in names:
                    f.unlink()
        for d in (stage / "apps").iterdir():
            if d.is_dir():
                shutil.rmtree(d)
        reg = stage / "apps" / "registry.yaml"
        reg.write_text(demo_registry(cfg, reg.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
        comp = stage / "policies" / "compliance.yaml"
        comp.write_text(demo_compliance(cfg, comp.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
        gen = stage / "scripts" / "generate_pipelines.py"
        for args in ([], ["--check"]):
            r = subprocess.run([sys.executable, str(gen), *args], capture_output=True, text=True)
            if r.returncode != 0:
                raise SystemExit(f"generating the demo configuration failed:\n{r.stdout}{r.stderr}")
        return read_tree(stage)


def app_pipeline(cfg: Config, app: AppSpec) -> str:
    image_job = f"""
          - job: image
            displayName: Build image
            dependsOn: test
            pool:
              vmImage: ubuntu-latest
            steps:
              - script: docker build -t {app.name}:$(Build.BuildId) .
                displayName: docker build
              # save the image as an artifact for the security image stage
              - template: modules/steps/save-image.yml@security
                parameters:
                  imageRef: {app.name}:$(Build.BuildId)
"""
    deploy = f"""
    imageArtifact: image

    deployStages:
      - stage: deploy_dev
        displayName: Deploy (demo)
        jobs:
          - deployment: deploy
            environment: {app.name}-dev
            pool:
              vmImage: ubuntu-latest
            strategy:
              runOnce:
                deploy:
                  steps:
                    - download: current
                      artifact: image
                    - script: |
                        docker load --input "$(Pipeline.Workspace)/image/image.tar"
                        echo "Deploy the scanned image {app.name}:$(Build.BuildId) here"
                      displayName: Deploy scanned image
"""
    return f"""# Pipeline of {app.name}, created by scripts/quickstart_azure.py.
# The security stages are injected by the envelope of {cfg.security.path}.
trigger:
  branches:
    include: [main]

resources:
  repositories:
    - repository: security
      type: git
      name: {cfg.security.path}
      ref: refs/tags/{cfg.tag}

extends:
  template: templates/envelope.yml@security
  parameters:
    appName: {app.name}

    buildStages:
      - stage: build
        displayName: Build and test
        jobs:
          - job: test
            displayName: Unit tests
            pool:
              vmImage: ubuntu-latest
            steps:
              - task: UsePythonVersion@0
                inputs:
                  versionSpec: '3.12'
              - script: |
                  python -m pip install -r requirements.txt
                  python -m unittest discover -s tests -v
                displayName: Unit tests
{image_job if app.image else ""}{deploy if app.image else ""}"""


def app_tree(cfg: Config, app: AppSpec) -> dict[str, bytes]:
    files = read_tree(ROOT / "examples" / "quickstart-app")
    if not app.image:
        files.pop("/Dockerfile", None)
    files["/azure-pipelines.yml"] = app_pipeline(cfg, app).encode()
    return files


def fake_token(seed: str) -> str:
    """Correctly formatted but FAKE GitHub token (stable per app, so re-runs push nothing new)."""
    rnd = random.Random(hashlib.sha256(seed.encode()).hexdigest())
    return "ghp_" + "".join(rnd.choices(string.ascii_letters + string.digits, k=36))


def smoke_tree(seed: str = "demo") -> dict[str, bytes]:
    files = read_tree(ROOT / "examples" / "dev-01-smoke")
    files["/SMOKE-TEST.md"] = files.pop("/README.md")
    files["/settings.py"] = (
        "# FAKE credential generated by scripts/quickstart_azure.py to test secret scanning.\n"
        f'GITHUB_TOKEN = "{fake_token(seed)}"\n').encode()
    return files


def blob_sha(content: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(content) + content).hexdigest()


def compute_changes(local: dict[str, bytes], remote: dict[str, str], delete_others: bool) -> list[dict]:
    """Push API changes turning `remote` ({path: blob id}) into `local`."""
    changes = []
    for path, content in sorted(local.items()):
        if path in remote and remote[path] == blob_sha(content):
            continue
        changes.append({
            "changeType": "edit" if path in remote else "add",
            "item": {"path": path},
            "newContent": {"content": base64.b64encode(content).decode(), "contentType": "base64encoded"},
        })
    if delete_others:
        changes += [{"changeType": "delete", "item": {"path": p}} for p in sorted(set(remote) - set(local))]
    return changes


# --------------------------------------------------------------------------- #
# REST client
# --------------------------------------------------------------------------- #
class Client:
    def __init__(self, org: str, pat: str):
        self.base = f"https://dev.azure.com/{org}"
        self.vssps = f"https://vssps.dev.azure.com/{org}"
        self.auth = "Basic " + base64.b64encode(f":{pat}".encode()).decode()

    def call(self, method: str, url: str, body: Any = None, api: str = API, params: dict | None = None,
             content_type: str = "application/json") -> Any:
        query = {**(params or {}), "api-version": api}
        full = f"{url}{'&' if '?' in url else '?'}{urllib.parse.urlencode(query)}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(full, data=data, method=method, headers={
            "Authorization": self.auth, "Accept": "application/json", "Content-Type": content_type})
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                text = resp.read().decode()
                if resp.status == 203 or text.lstrip().startswith("<"):
                    raise AzureError(401, "not authenticated (check the PAT and its organisation)")
                return json.loads(text) if text.strip() else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")
            try:
                detail = json.loads(detail).get("message", detail)
            except ValueError:
                pass
            raise AzureError(exc.code, f"{method} {url}: {str(detail)[:400]}") from exc
        except urllib.error.URLError as exc:
            raise AzureError(0, f"{method} {url}: {exc.reason}") from exc

    def org(self, path: str) -> str:
        return f"{self.base}/_apis/{path}"

    def proj(self, project: str, path: str) -> str:
        return f"{self.base}/{urllib.parse.quote(project)}/_apis/{path}"


# --------------------------------------------------------------------------- #
# Steps
# --------------------------------------------------------------------------- #
class Quickstart:
    def __init__(self, cfg: Config, client: Client, apply: bool, out: Callable[[str], None] = print,
                 sleep: Callable[[float], None] = time.sleep):
        self.cfg, self.c, self.apply, self.out, self.sleep = cfg, client, apply, out, sleep
        self.projects: dict[str, dict] = {}
        self.repos: dict[str, dict] = {}       # "project/repo" -> repo json
        self.defs: dict[str, dict] = {}        # pipeline name -> definition json
        self.links: list[str] = []
        self.warnings: list[str] = []
        self.me: dict = {}
        self.instance_id: str | None = None

    # ---------------------------------------------------------------- helpers
    def log(self, msg: str) -> None:
        self.out(msg)

    def doing(self, msg: str) -> bool:
        self.out(("  + " if self.apply else "  ~ would ") + msg)
        return self.apply

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)
        self.out(f"  ! {msg}")

    def get_or_none(self, url: str, **kw) -> Any:
        try:
            return self.c.call("GET", url, **kw)
        except AzureError as exc:
            if exc.status == 404:
                return None
            raise

    # ---------------------------------------------------------------- 0. who am I
    def connect(self) -> None:
        data = self.c.call("GET", self.c.org("connectionData"), api=PREVIEW)
        self.me = data.get("authenticatedUser") or {}
        self.instance_id = data.get("instanceId")
        if not self.me.get("id") or self.me.get("id") == "aa442e76-7c8d-4a2e-8b16-f0b0d6b3fa5c":
            raise AzureError(401, "the PAT is not accepted by this organisation")
        name = self.me.get("providerDisplayName") or self.me.get("customDisplayName") or self.me["id"]
        self.log(f"Connected to {self.c.base} as {name}")

    # ---------------------------------------------------------------- 1. projects / repos
    def ensure_project(self, name: str) -> dict | None:
        project = self.get_or_none(self.c.org(f"projects/{urllib.parse.quote(name)}"))
        if project:
            self.log(f"  = project {name}")
        elif self.doing(f"create project {name}"):
            process = next((p for p in self.c.call("GET", self.c.org("process/processes")).get("value", [])
                            if p.get("isDefault")), None)
            if not process:
                raise AzureError(0, "no default process template found")
            op = self.c.call("POST", self.c.org("projects"), {
                "name": name, "description": "Created by cisd-security quickstart",
                "capabilities": {"versioncontrol": {"sourceControlType": "Git"},
                                 "processTemplate": {"templateTypeId": process["id"]}}})
            for _ in range(60):
                status = self.c.call("GET", self.c.org(f"operations/{op['id']}")).get("status")
                if status == "succeeded":
                    break
                if status in ("failed", "cancelled"):
                    raise AzureError(0, f"creating project {name} {status}")
                self.sleep(2)
            project = self.c.call("GET", self.c.org(f"projects/{urllib.parse.quote(name)}"))
        if project:
            self.projects[name] = project
        return project

    def ensure_repo(self, ref: RepoRef) -> dict | None:
        if ref.project not in self.projects:
            self.doing(f"create repository {ref.path}")
            return None
        repo = self.get_or_none(self.c.proj(ref.project, f"git/repositories/{urllib.parse.quote(ref.repo)}"))
        if repo:
            self.log(f"  = repository {ref.path}")
        elif self.doing(f"create repository {ref.path}"):
            repo = self.c.call("POST", self.c.proj(ref.project, "git/repositories"),
                               {"name": ref.repo, "project": {"id": self.projects[ref.project]["id"]}})
        if repo:
            self.repos[ref.path] = repo
        return repo

    # ---------------------------------------------------------------- 2. content
    def branch_tip(self, ref: RepoRef, branch: str) -> str | None:
        repo = self.repos.get(ref.path)
        if not repo:
            return None
        refs = self.c.call("GET", self.c.proj(ref.project, f"git/repositories/{repo['id']}/refs"),
                           params={"filter": f"heads/{branch}"}).get("value", [])
        return next((r["objectId"] for r in refs if r["name"] == f"refs/heads/{branch}"), None)

    def remote_files(self, ref: RepoRef, branch: str) -> dict[str, str]:
        repo = self.repos[ref.path]
        items = self.c.call("GET", self.c.proj(ref.project, f"git/repositories/{repo['id']}/items"), params={
            "recursionLevel": "Full", "versionDescriptor.version": branch,
            "versionDescriptor.versionType": "branch"}).get("value", [])
        return {i["path"]: i["objectId"] for i in items if not i.get("isFolder") and i.get("gitObjectType") != "tree"}

    def sync(self, ref: RepoRef, branch: str, files: dict[str, bytes], message: str, delete_others: bool,
             base_branch: str | None = None) -> str | None:
        """Make `branch` contain `files`; returns the tip commit id."""
        repo = self.repos.get(ref.path)
        if not repo:
            self.doing(f"push {len(files)} file(s) to {ref.path}@{branch}")
            return None
        tip = self.branch_tip(ref, branch)
        parent = tip or (self.branch_tip(ref, base_branch) if base_branch else None)
        remote = self.remote_files(ref, branch if tip else base_branch) if parent else {}
        changes = compute_changes(files, remote, delete_others)
        if not changes:
            self.log(f"  = {ref.path}@{branch} is up to date")
            return tip
        if not self.doing(f"push {len(changes)} change(s) to {ref.path}@{branch}"):
            return tip
        commit = {"comment": message, "changes": changes}
        if parent and not tip:
            commit["parents"] = [parent]
        result = self.c.call("POST", self.c.proj(ref.project, f"git/repositories/{repo['id']}/pushes"), {
            "refUpdates": [{"name": f"refs/heads/{branch}", "oldObjectId": tip or ZERO}],
            "commits": [commit]})
        return result["commits"][-1]["commitId"]

    def set_default_branch(self, ref: RepoRef) -> None:
        repo = self.repos.get(ref.path)
        if repo and repo.get("defaultBranch") != "refs/heads/main" and self.doing(f"default branch of {ref.path} -> main"):
            self.c.call("PATCH", self.c.proj(ref.project, f"git/repositories/{repo['id']}"),
                        {"defaultBranch": "refs/heads/main"})

    def ensure_tag(self, ref: RepoRef, tag: str, commit: str | None) -> None:
        repo = self.repos.get(ref.path)
        if not repo or not commit:
            self.doing(f"tag {ref.path} refs/tags/{tag}")
            return
        refs = self.c.call("GET", self.c.proj(ref.project, f"git/repositories/{repo['id']}/refs"),
                           params={"filter": f"tags/{tag}"}).get("value", [])
        current = next((r["objectId"] for r in refs if r["name"] == f"refs/tags/{tag}"), None)
        if current == commit:
            self.log(f"  = tag {tag} on {commit[:8]}")
            return
        # demo only: the tag is moved to the new commit (see docs/releasing.md)
        if self.doing(f"{'move' if current else 'create'} tag {tag} -> {commit[:8]}"):
            self.c.call("POST", self.c.proj(ref.project, f"git/repositories/{repo['id']}/refs"),
                        [{"name": f"refs/tags/{tag}", "oldObjectId": current or ZERO, "newObjectId": commit}])

    # ---------------------------------------------------------------- 3. pipelines
    def queue_id(self, project: str) -> int | None:
        queues = self.c.call("GET", self.c.proj(project, "distributedtask/queues"), api=PREVIEW,
                             params={"queueName": "Azure Pipelines"}).get("value", [])
        return queues[0]["id"] if queues else None

    def ensure_pipeline(self, project: str, name: str, folder: str, repo_ref: RepoRef, yaml_path: str) -> dict | None:
        repo = self.repos.get(repo_ref.path)
        if project not in self.projects or not repo:
            self.doing(f"create pipeline {project}/{name} ({repo_ref.path}:{yaml_path})")
            return None
        found = self.c.call("GET", self.c.proj(project, "build/definitions"), params={"name": name}).get("value", [])
        if found:
            self.log(f"  = pipeline {project}/{name}")
            definition = found[0]
        elif self.doing(f"create pipeline {project}/{name} ({repo_ref.path}:{yaml_path})"):
            queue = self.queue_id(project)
            if queue is None:
                raise AzureError(0, f"no 'Azure Pipelines' agent queue in project {project}")
            definition = self.c.call("POST", self.c.proj(project, "build/definitions"), {
                "name": name, "path": folder, "type": "build", "quality": "definition",
                "queue": {"id": queue},
                "process": {"type": 2, "yamlFilename": yaml_path},
                "repository": {"id": repo["id"], "name": repo["name"], "type": "TfsGit",
                               "url": repo.get("remoteUrl"), "defaultBranch": "refs/heads/main"},
                "triggers": [{"triggerType": "continuousIntegration", "settingsSourceType": 2,
                              "branchFilters": [], "pathFilters": [], "batchChanges": False,
                              "maxConcurrentBuildsPerBranch": 1}],
            })
        else:
            return None
        definition["_project"] = project
        self.defs[name] = definition
        self.links.append(f"{self.c.base}/{urllib.parse.quote(project)}/_build?definitionId={definition['id']}  ({name})")
        return definition

    # ---------------------------------------------------------------- 4. permissions
    def build_service_descriptor(self, project: str) -> str | None:
        display = f"{project} Build Service ({self.cfg.org})"
        try:
            found = self.c.call("GET", f"{self.c.vssps}/_apis/identities", params={
                "searchFilter": "General", "filterValue": display, "queryMembership": "None"}).get("value", [])
        except AzureError:
            found = []
        if found:
            return found[0]["descriptor"]
        project_id = (self.projects.get(project) or {}).get("id")
        if self.instance_id and project_id:
            # well-known form of a project-scoped build service identity
            return f"Microsoft.TeamFoundation.ServiceIdentity;{self.instance_id}:Build:{project_id}"
        return None

    def grant_read(self, build_project: str, repo_ref: RepoRef) -> None:
        if build_project == repo_ref.project:
            return
        what = f"Read on {repo_ref.path} for '{build_project} Build Service ({self.cfg.org})'"
        repo, project = self.repos.get(repo_ref.path), self.projects.get(repo_ref.project)
        if not (repo and project) or not self.doing(f"grant {what}"):
            return
        descriptor = self.build_service_descriptor(build_project)
        if not descriptor:
            self.warn(f"could not find the build service of {build_project}: grant {what} by hand "
                      f"(Project settings > Repositories > {repo_ref.repo} > Security)")
            return
        try:
            self.c.call("POST", self.c.org(f"accesscontrolentries/{GIT_NAMESPACE}"), {
                "token": f"repoV2/{project['id']}/{repo['id']}", "merge": True,
                "accessControlEntries": [{"descriptor": descriptor, "allow": GIT_READ, "deny": 0}]})
        except AzureError as exc:
            self.warn(f"granting {what} failed ({exc}); do it by hand")

    def authorize(self, pipeline_names: list[str], repo_ref: RepoRef) -> None:
        repo, project = self.repos.get(repo_ref.path), self.projects.get(repo_ref.project)
        by_project: dict[str, list[dict]] = {}
        for n in pipeline_names:
            if n in self.defs:
                by_project.setdefault(self.defs[n]["_project"], []).append(self.defs[n])
        if not (repo and project and by_project):
            self.doing(f"authorize {', '.join(pipeline_names)} to use {repo_ref.path}")
            return
        for pipeline_project, defs in by_project.items():
            names = ", ".join(d["name"] for d in defs)
            if not self.doing(f"authorize {names} to use repository {repo_ref.path}"):
                continue
            try:
                self.c.call("PATCH", self.c.proj(pipeline_project,
                                                 f"pipelines/pipelinepermissions/repository/{project['id']}.{repo['id']}"),
                            {"pipelines": [{"id": d["id"], "authorized": True} for d in defs]}, api=PREVIEW)
            except AzureError as exc:
                self.warn(f"authorizing {names} on {repo_ref.path} failed ({exc}): click 'Permit' on the first run")

    # ---------------------------------------------------------------- 5. branch policies
    def ensure_policies(self, app: AppSpec) -> None:
        repo, pr_def = self.repos.get(app.ref.path), self.defs.get(f"sec-{app.name}-pr")
        if not (repo and pr_def):
            self.doing(f"branch policies on {app.ref.path}@main (Security gate + reviewer on /azure-pipelines.yml)")
            return
        existing = self.c.call("GET", self.c.proj(app.ref.project, "git/policy/configurations"),
                               params={"repositoryId": repo["id"], "refName": "refs/heads/main"}).get("value", [])
        scope = [{"repositoryId": repo["id"], "refName": "refs/heads/main", "matchKind": "exact"}]
        has_build = any(p["type"]["id"] == BUILD_POLICY and p["settings"].get("buildDefinitionId") == pr_def["id"]
                        for p in existing)
        has_reviewer = any(p["type"]["id"] == REVIEWER_POLICY
                           and "/azure-pipelines.yml" in (p["settings"].get("filenamePatterns") or []) for p in existing)
        url = self.c.proj(app.ref.project, "policy/configurations")
        if has_build:
            self.log(f"  = Build Validation sec-{app.name}-pr on {app.ref.path}@main")
        elif self.doing(f"Build Validation (Required) sec-{app.name}-pr on {app.ref.path}@main"):
            self.c.call("POST", url, {"isEnabled": True, "isBlocking": True, "type": {"id": BUILD_POLICY},
                                      "settings": {"buildDefinitionId": pr_def["id"], "displayName": "Security gate",
                                                   "queueOnSourceUpdateOnly": False, "manualQueueOnly": False,
                                                   "validDuration": 0, "scope": scope}})
        if has_reviewer:
            self.log(f"  = required reviewer on {app.ref.path}:/azure-pipelines.yml")
        elif self.doing(f"required reviewer (you) on {app.ref.path}:/azure-pipelines.yml"):
            self.c.call("POST", url, {"isEnabled": True, "isBlocking": True, "type": {"id": REVIEWER_POLICY},
                                      "settings": {"requiredReviewerIds": [self.me["id"]], "minimumApproverCount": 1,
                                                   "creatorVoteCounts": True,
                                                   "filenamePatterns": ["/azure-pipelines.yml"],
                                                   "message": "Pipeline changes need Security team approval",
                                                   "scope": scope}})

    # ---------------------------------------------------------------- 6. test PR
    def ensure_test_pr(self, app: AppSpec) -> None:
        repo = self.repos.get(app.ref.path)
        tip = self.sync(app.ref, TEST_BRANCH, smoke_tree(app.ref.path), "Security gate smoke test (deliberately vulnerable)",
                        delete_others=False, base_branch="main") if repo else None
        if not repo:
            self.doing(f"pull request {TEST_BRANCH} -> main in {app.ref.path}")
            return
        prs = self.c.call("GET", self.c.proj(app.ref.project, f"git/repositories/{repo['id']}/pullrequests"), params={
            "searchCriteria.sourceRefName": f"refs/heads/{TEST_BRANCH}", "searchCriteria.status": "active"}).get("value", [])
        if prs:
            pr = prs[0]
            self.log(f"  = pull request !{pr['pullRequestId']} in {app.ref.path}")
        elif tip and self.doing(f"pull request {TEST_BRANCH} -> main in {app.ref.path}"):
            pr = self.c.call("POST", self.c.proj(app.ref.project, f"git/repositories/{repo['id']}/pullrequests"), {
                "sourceRefName": f"refs/heads/{TEST_BRANCH}", "targetRefName": "refs/heads/main",
                "title": "[TEST] Security gate smoke test - do not merge",
                "description": "Deliberately vulnerable code (see SMOKE-TEST.md). The 'Security gate' policy "
                               "must FAIL and block the merge. The token in settings.py is fake."})
        else:
            return
        self.links.append(f"{self.c.base}/{urllib.parse.quote(app.ref.project)}/_git/"
                          f"{urllib.parse.quote(app.ref.repo)}/pullrequest/{pr['pullRequestId']}  (test PR {app.name})")

    # ---------------------------------------------------------------- 7. runs
    def queue(self, name: str) -> None:
        d = self.defs.get(name)
        if not d:
            self.doing(f"queue {name}")
            return
        if self.doing(f"queue {name}"):
            try:
                self.c.call("POST", self.c.proj(d["_project"], f"pipelines/{d['id']}/runs"),
                            {"resources": {"repositories": {"self": {"refName": "refs/heads/main"}}}})
            except AzureError as exc:
                self.warn(f"queueing {name} failed ({exc}); run it from the UI")

    # ---------------------------------------------------------------- all
    def run(self) -> int:
        cfg, sec = self.cfg, self.cfg.security
        self.log(f"Mode: {'APPLY' if self.apply else 'PREVIEW (read-only, add --apply to make changes)'}")
        self.connect()

        self.log("\n[1/8] Projects and repositories")
        for p in cfg.projects:
            self.ensure_project(p)
        for ref in [sec] + [a.ref for a in cfg.apps]:
            self.ensure_repo(ref)

        self.log(f"\n[2/8] Security repository {sec.path}")
        tree = build_security_tree(cfg)
        sec_tip = self.sync(sec, "main", tree, "cisd-security quickstart: demo configuration", delete_others=True)
        self.set_default_branch(sec)
        self.ensure_tag(sec, cfg.tag, sec_tip)

        self.log("\n[3/8] Application repositories")
        for app in cfg.apps:
            self.sync(app.ref, "main", app_tree(cfg, app), "Demo app + pipeline extending the security envelope",
                      delete_others=False)
            self.set_default_branch(app.ref)

        self.log("\n[4/8] Pipelines")
        for app in cfg.apps:
            self.ensure_pipeline(app.ref.project, f"sec-{app.name}-pr", f"\\security\\{app.name}", sec,
                                 f"/apps/{app.name}/security-pr.yml")
            self.ensure_pipeline(sec.project, f"sec-{app.name}-full", f"\\security\\{app.name}", sec,
                                 f"/apps/{app.name}/security-full.yml")
            self.ensure_pipeline(app.ref.project, app.name, "\\", app.ref, "/azure-pipelines.yml")
        self.ensure_pipeline(sec.project, "cisd-security-selftest", "\\security", sec, "/pipelines/selftest.yml")
        self.ensure_pipeline(sec.project, "cisd-security-compliance", "\\security", sec, "/pipelines/compliance-audit.yml")

        self.log("\n[5/8] Permissions")
        for app in cfg.apps:
            self.grant_read(app.ref.project, sec)        # app pipeline + sec-<app>-pr read the security repo
            self.grant_read(sec.project, app.ref)        # sec-<app>-full / compliance read the app repo
            self.authorize([app.name, f"sec-{app.name}-pr"], sec)
            self.authorize([f"sec-{app.name}-pr", f"sec-{app.name}-full", app.name], app.ref)

        self.log("\n[6/8] Branch policies")
        for app in cfg.apps:
            self.ensure_policies(app)

        self.log("\n[7/8] Test pull requests")
        if cfg.test_pull_requests:
            for app in cfg.apps:
                self.ensure_test_pr(app)
        else:
            self.log("  (disabled in the config)")

        self.log("\n[8/8] Runs")
        if cfg.queue_runs:
            for name in [a.name for a in cfg.apps] + [f"sec-{a.name}-full" for a in cfg.apps] + ["cisd-security-selftest"]:
                self.queue(name)
        else:
            self.log("  (disabled in the config)")

        self.log("\nLinks:")
        for link in self.links:
            self.log(f"  {link}")
        self.log("\nNot automated (see docs/required-template-check.md): Required template check on the"
                 f" environment(s) {', '.join(a.name + '-dev' for a in cfg.apps if a.image) or '-'}"
                 " - they are created by the first deployment run.")
        if self.warnings:
            self.log("\nWarnings:")
            for w in self.warnings:
                self.log(f"  - {w}")
        return 0


def read_pat() -> str:
    pat = os.environ.get("AZURE_DEVOPS_EXT_PAT", "").strip()
    if not pat:
        pat = getpass.getpass("Azure DevOps PAT (input hidden): ").strip()
    if not pat:
        raise SystemExit("a PAT is required (AZURE_DEVOPS_EXT_PAT or prompt)")
    return pat


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", type=Path, default=ROOT / "quickstart" / "azure-demo.yaml")
    ap.add_argument("--apply", action="store_true", help="make the changes (default: preview only)")
    ap.add_argument("--show-pipeline", metavar="APP", help="print the azure-pipelines.yml generated for APP and exit")
    args = ap.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.show_pipeline:
        app = next((a for a in cfg.apps if a.name == args.show_pipeline), None)
        if not app:
            print(f"ERROR: no app {args.show_pipeline!r} in {args.config}", file=sys.stderr)
            return 2
        print(app_pipeline(cfg, app))
        return 0
    try:
        return Quickstart(cfg, Client(cfg.org, read_pat()), args.apply).run()
    except AzureError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        if exc.status in (401, 403):
            print("Check that the PAT belongs to this organisation, is not expired, and has the scopes "
                  "listed in --help.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
