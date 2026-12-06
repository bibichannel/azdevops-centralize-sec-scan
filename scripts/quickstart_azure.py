#!/usr/bin/env python3
"""Quick start: set up a complete TEST environment on Azure DevOps in one command.

Works on macOS, Windows and Linux with Python >= 3.9 + PyYAML only: no git,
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

A branch already protected by branch policies (second run) is updated through
a pull request from quickstart/update, approved by you and set to
auto-complete: it merges only when the Security gate passes.

Clean up (preview, then delete):
    python scripts/quickstart_azure.py --destroy
    python scripts/quickstart_azure.py --destroy --apply [--delete-repos] [--delete-projects]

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
PROJECT_NAMESPACE = "52d39943-cb85-4d7f-8fa8-c6baac873819"
PROJECT_VIEW = 1    # GENERIC_READ = "View project-level information"
TEST_BRANCH = "test/security-gate"
UPDATE_BRANCH = "quickstart/update"
REVIEWER_MESSAGE = "Pipeline changes need Security team approval"
DD_GROUP = "cisd-defectdojo"
DD_GROUP_NOTE = "DefectDojo API key for the cisd-security jobs (created by scripts/quickstart_azure.py)"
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
    agent_pool: str | None = None        # self-hosted pool; None = Microsoft-hosted ubuntu-latest
    agent_name: str | None = None        # optional: pin the jobs to one agent of the pool
    defectdojo_url: str | None = None    # central findings store, as reachable from the agents

    @property
    def pool(self) -> dict:
        if not self.agent_pool:
            return {"vmImage": "ubuntu-latest"}
        pool: dict = {"name": self.agent_pool}
        if self.agent_name:
            pool["demands"] = [f"Agent.Name -equals {self.agent_name}"]
        return pool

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
    agent = raw.get("agent") or {}
    pool_name = str(agent.get("pool") or "").strip() or None
    agent_name = str(agent.get("name") or "").strip() or None
    if agent_name and not pool_name:
        raise ValueError(f"{path}: agent.name needs agent.pool")
    return Config(security=security, tag=str(raw.get("envelope_tag") or "v2"), apps=apps,
                  test_pull_requests=bool(opts.get("test_pull_requests", True)),
                  queue_runs=bool(opts.get("queue_runs", True)),
                  agent_pool=pool_name, agent_name=agent_name,
                  defectdojo_url=str((raw.get("defectdojo") or {}).get("url") or "").rstrip("/") or None)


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
        **({"defectdojo": {"enabled": True, "url": cfg.defectdojo_url, "variable_group": DD_GROUP,
                           "product_type": "cisd-security"}} if cfg.defectdojo_url else {}),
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


def write_lf(path: Path, text: str) -> None:
    # Path.write_text(newline=...) needs Python 3.10; macOS ships 3.9
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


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
        write_lf(reg, demo_registry(cfg, reg.read_text(encoding="utf-8")))
        comp = stage / "policies" / "compliance.yaml"
        write_lf(comp, demo_compliance(cfg, comp.read_text(encoding="utf-8")))
        gen = stage / "scripts" / "generate_pipelines.py"
        pool_args: list[str] = []
        if cfg.agent_pool:
            pool_args = ["--set-pool", cfg.agent_pool]
            if cfg.agent_name:
                pool_args += ["--pool-demand", f"Agent.Name -equals {cfg.agent_name}"]
        for args in (pool_args, ["--check"]):
            r = subprocess.run([sys.executable, str(gen), *args], capture_output=True, text=True)
            if r.returncode != 0:
                raise SystemExit(f"generating the demo configuration failed:\n{r.stdout}{r.stderr}")
        return read_tree(stage)


def pool_block(cfg: Config, indent: int) -> str:
    text = yaml.safe_dump({"pool": cfg.pool}, sort_keys=False, default_flow_style=False)
    return "".join(" " * indent + line + "\n" for line in text.splitlines())


def app_pipeline(cfg: Config, app: AppSpec) -> str:
    image_job = f"""
          - job: image
            displayName: Build image
            dependsOn: test
{pool_block(cfg, 12)}            steps:
              - script: docker build -t {app.name}:$(Build.BuildId) .
                displayName: docker build
              # save the image as an artifact for the security image stage
              - template: /modules/steps/save-image.yml@security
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
{pool_block(cfg, 12)}            strategy:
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
{pool_block(cfg, 12)}            steps:
              # plain python3 + venv: works on Microsoft-hosted and self-hosted agents
              # (UsePythonVersion@0 needs a pre-filled tool cache on self-hosted agents)
              - script: |
                  python3 -m venv .venv
                  .venv/bin/python -m pip install -r requirements.txt
                  .venv/bin/python -m unittest discover -s tests -v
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
# What the quickstart created (so --destroy knows what it may delete)
# --------------------------------------------------------------------------- #
class State:
    """Projects and repositories CREATED by --apply (pre-existing ones are never recorded)."""

    def __init__(self, path: Path | None):
        self.path = path
        data: dict = {}
        if path and path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except ValueError:
                data = {}
        self.projects: list[str] = list(data.get("created_projects") or [])
        self.repos: list[str] = list(data.get("created_repos") or [])

    def add(self, kind: str, name: str) -> None:
        items = self.projects if kind == "project" else self.repos
        if name not in items:
            items.append(name)
            self.save()

    def remove(self, kind: str, name: str) -> None:
        items = self.projects if kind == "project" else self.repos
        if name in items:
            items.remove(name)
            self.save()

    def save(self) -> None:
        if not self.path:
            return
        if not self.projects and not self.repos:
            if self.path.exists():
                self.path.unlink()
            return
        self.path.write_text(json.dumps({
            "note": "written by scripts/quickstart_azure.py; used by --destroy",
            "created_projects": self.projects, "created_repos": self.repos}, indent=2), encoding="utf-8")


def state_path(config: Path) -> Path:
    return config.resolve().parent / ".quickstart-state.json"


# --------------------------------------------------------------------------- #
# Steps
# --------------------------------------------------------------------------- #
class Quickstart:
    def __init__(self, cfg: Config, client: Client, apply: bool, out: Callable[[str], None] = print,
                 sleep: Callable[[float], None] = time.sleep, state: State | None = None):
        self.cfg, self.c, self.apply, self.out, self.sleep = cfg, client, apply, out, sleep
        self.state = state or State(None)
        self.projects: dict[str, dict] = {}
        self.repos: dict[str, dict] = {}       # "project/repo" -> repo json
        self.defs: dict[str, dict] = {}        # pipeline name -> definition json
        self.links: list[str] = []
        self.warnings: list[str] = []
        self.me: dict = {}
        self.instance_id: str | None = None
        self.pending_prs: set[str] = set()     # repos updated through a PR (not merged yet)
        self.queues: dict[str, dict[str, int]] = {}   # project -> pool name -> queue id
        self.pool_id: int | None = None
        self.dd_key: Callable[[], str] = read_defectdojo_key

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
            self.state.add("project", name)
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
            self.state.add("repo", ref.path)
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
        try:
            result = self.c.call("POST", self.c.proj(ref.project, f"git/repositories/{repo['id']}/pushes"), {
                "refUpdates": [{"name": f"refs/heads/{branch}", "oldObjectId": tip or ZERO}],
                "commits": [commit]})
        except AzureError as exc:
            if not (exc.status in (400, 403) and ("TF402455" in str(exc) or "pull request" in str(exc).lower())):
                raise
            # the branch is protected by branch policies (e.g. by a previous run):
            # go through a pull request like everybody else
            self.log(f"  ~ {ref.path}@{branch} is protected by branch policies: updating it through a pull request")
            self.update_via_pr(ref, branch, files, message, delete_others)
            return tip
        return result["commits"][-1]["commitId"]

    def update_via_pr(self, ref: RepoRef, branch: str, files: dict[str, bytes], message: str,
                      delete_others: bool) -> None:
        """Push to UPDATE_BRANCH and open an auto-completing PR (approved by you, gated by the policies)."""
        repo = self.repos[ref.path]
        source = UPDATE_BRANCH
        base = self.c.proj(ref.project, f"git/repositories/{repo['id']}/pullrequests")
        prs = self.c.call("GET", base, params={"searchCriteria.sourceRefName": f"refs/heads/{source}",
                                               "searchCriteria.status": "active"}).get("value", [])
        current = self.branch_tip(ref, source)
        if current and not prs:
            # leftover branch of an earlier update: restart it from the protected branch
            self.c.call("POST", self.c.proj(ref.project, f"git/repositories/{repo['id']}/refs"),
                        [{"name": f"refs/heads/{source}", "oldObjectId": current, "newObjectId": ZERO}])
        self.sync(ref, source, files, message, delete_others, base_branch=branch)
        pr = prs[0] if prs else self.c.call("POST", base, {
            "sourceRefName": f"refs/heads/{source}", "targetRefName": f"refs/heads/{branch}",
            "title": f"quickstart: {message}",
            "description": "Opened by scripts/quickstart_azure.py because the branch is protected. "
                           "Auto-completes when the Security gate and the other policies pass."})
        pr_id = pr["pullRequestId"]
        try:
            self.c.call("PUT", f"{base}/{pr_id}/reviewers/{self.me['id']}", {"vote": 10, "id": self.me["id"]})
            self.c.call("PATCH", f"{base}/{pr_id}", {
                "autoCompleteSetBy": {"id": self.me["id"]},
                "completionOptions": {"deleteSourceBranch": True, "mergeStrategy": "squash",
                                      "transitionWorkItems": False}})
            note = "approved by you, auto-completes when the policies pass"
        except AzureError as exc:
            note = f"approve and complete it yourself ({exc})"
            self.warn(f"{ref.path}: update PR !{pr_id} needs your action: {note}")
        self.pending_prs.add(ref.path)
        self.links.append(f"{self.c.base}/{urllib.parse.quote(ref.project)}/_git/{urllib.parse.quote(ref.repo)}"
                          f"/pullrequest/{pr_id}  (update PR {ref.repo}: {note})")
        self.log(f"  + update PR !{pr_id} in {ref.path} ({note})")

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
        name = self.cfg.agent_pool or "Azure Pipelines"
        if name in self.queues.get(project, {}):
            return self.queues[project][name]
        queues = self.c.call("GET", self.c.proj(project, "distributedtask/queues"), api=PREVIEW,
                             params={"queueName": name}).get("value", [])
        return queues[0]["id"] if queues else None

    def ensure_pool(self) -> None:
        """Self-hosted pool: exists, has an online agent, is usable from every project."""
        cfg = self.cfg
        if not cfg.agent_pool:
            self.log("  = Microsoft-hosted agents (ubuntu-latest)")
            return
        pools = self.c.call("GET", self.c.org("distributedtask/pools"), params={"poolName": cfg.agent_pool}).get("value", [])
        pool = next((p for p in pools if p.get("name") == cfg.agent_pool), None)
        if not pool:
            names = [p.get("name") for p in self.c.call("GET", self.c.org("distributedtask/pools")).get("value", [])]
            raise AzureError(404, f"agent pool {cfg.agent_pool!r} not found in the organisation; pools: {', '.join(map(str, names))}")
        self.pool_id = pool["id"]
        agents = self.c.call("GET", self.c.org(f"distributedtask/pools/{pool['id']}/agents"),
                             params={"includeCapabilities": "true"}).get("value", [])
        usable = [a for a in agents if a.get("enabled", True) and (not cfg.agent_name or a.get("name") == cfg.agent_name)]
        if cfg.agent_name and not usable:
            raise AzureError(404, f"agent {cfg.agent_name!r} not found in pool {cfg.agent_pool!r}; agents: "
                                  f"{', '.join(a.get('name', '?') for a in agents) or 'none'}")
        online = [a for a in usable if str(a.get("status")).lower() == "online"]
        what = f"agent {cfg.agent_name}" if cfg.agent_name else f"{len(usable)} agent(s)"
        self.log(f"  = pool {cfg.agent_pool} (id {pool['id']}): {what}, {len(online)} online")
        if not online:
            self.warn(f"no online agent in pool {cfg.agent_pool}: runs will wait in the queue until one is online")
        for a in usable:
            caps = {k.lower() for k in (a.get("systemCapabilities") or {})} | \
                   {k.lower() for k in (a.get("userCapabilities") or {})}
            missing = [c for c in ("docker", "git", "python3") if c not in caps]
            if missing:
                # hint only: capabilities are scanned when the agent STARTS (a tool installed later is
                # not reported until the agent service restarts)
                self.warn(f"agent {a.get('name')}: {', '.join(missing)} not in its capabilities (scanned when the agent "
                          "starts: restart the agent service after installing tools / adding its user to the docker "
                          "group) - see docs/self-hosted-agents.md")
        for project in cfg.projects:
            if project not in self.projects:
                self.doing(f"add pool {cfg.agent_pool} to project {project}")
                continue
            qid = self.queue_id(project)
            if qid:
                self.log(f"  = pool {cfg.agent_pool} available in project {project} (queue {qid})")
            elif self.doing(f"add pool {cfg.agent_pool} to project {project}"):
                qid = self.c.call("POST", self.c.proj(project, "distributedtask/queues"), {
                    "name": cfg.agent_pool, "pool": {"id": pool["id"]}}, api=PREVIEW,
                    params={"authorizePipelines": "false"})["id"]
            if qid:
                self.queues.setdefault(project, {})[cfg.agent_pool] = qid

    def check_defectdojo(self) -> str | None:
        """Is DefectDojo reachable from here with the key? (the agents may still reach it when we cannot)"""
        url = self.cfg.defectdojo_url
        key = self.dd_key()
        try:
            req = urllib.request.Request(f"{url}/api/v2/user_profile/",
                                         headers={"Authorization": f"Token {key}", "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                user = (json.loads(resp.read().decode() or "{}").get("user") or {}).get("username", "?")
            self.log(f"  = DefectDojo {url}: key of user '{user}' accepted")
        except urllib.error.HTTPError as exc:
            self.warn(f"DefectDojo {url} rejected the API key (HTTP {exc.code}) - check DEFECTDOJO_API_KEY")
        except (urllib.error.URLError, OSError) as exc:
            self.warn(f"DefectDojo {url} is not reachable from this computer ({getattr(exc, 'reason', exc)}); "
                      "the agents must reach it")
        return key

    def ensure_defectdojo_groups(self) -> None:
        """Variable group with the secret DEFECTDOJO_API_KEY in every project, usable by its pipelines."""
        if not self.cfg.defectdojo_url:
            self.log("  (DefectDojo not configured)")
            return
        key = self.check_defectdojo()
        for project in self.cfg.projects:
            info = self.projects.get(project)
            if not info:
                self.doing(f"variable group {DD_GROUP} in project {project}")
                continue
            groups = self.c.call("GET", self.c.proj(project, "distributedtask/variablegroups"),
                                 params={"groupName": DD_GROUP}).get("value", [])
            body = {"name": DD_GROUP, "description": DD_GROUP_NOTE, "type": "Vsts",
                    "variables": {"DEFECTDOJO_API_KEY": {"value": key, "isSecret": True}},
                    "variableGroupProjectReferences": [{"name": DD_GROUP, "description": DD_GROUP_NOTE,
                                                        "projectReference": {"id": info["id"], "name": project}}]}
            if groups:
                group = groups[0]
                if self.doing(f"update secret DEFECTDOJO_API_KEY of variable group {project}/{DD_GROUP}"):
                    self.c.call("PUT", self.c.org(f"distributedtask/variablegroups/{group['id']}"), body)
            elif self.doing(f"variable group {project}/{DD_GROUP} with the secret DEFECTDOJO_API_KEY"):
                group = self.c.call("POST", self.c.org("distributedtask/variablegroups"), body)
            else:
                continue
            defs = [d for d in self.defs.values() if d["_project"] == project]
            if defs and self.doing(f"authorize {len(defs)} pipeline(s) of {project} to use {DD_GROUP}"):
                try:
                    self.c.call("PATCH", self.c.proj(project, f"pipelines/pipelinepermissions/variablegroup/{group['id']}"),
                                {"pipelines": [{"id": d["id"], "authorized": True} for d in defs]}, api=PREVIEW)
                except AzureError as exc:
                    self.warn(f"authorizing {DD_GROUP} in {project} failed ({exc}): click 'Permit' on the first run")

    def authorize_pool(self) -> None:
        """Let the quickstart's pipelines use the self-hosted pool without a 'Permit' click."""
        if not self.cfg.agent_pool:
            return
        by_project: dict[str, list[dict]] = {}
        for d in self.defs.values():
            by_project.setdefault(d["_project"], []).append(d)
        for project, defs in by_project.items():
            qid = self.queues.get(project, {}).get(self.cfg.agent_pool)
            if not qid or not self.doing(f"authorize {len(defs)} pipeline(s) of {project} to use pool {self.cfg.agent_pool}"):
                continue
            try:
                self.c.call("PATCH", self.c.proj(project, f"pipelines/pipelinepermissions/queue/{qid}"),
                            {"pipelines": [{"id": d["id"], "authorized": True} for d in defs]}, api=PREVIEW)
            except AzureError as exc:
                self.warn(f"authorizing pool {self.cfg.agent_pool} in {project} failed ({exc}): click 'Permit' on the first run")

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
                raise AzureError(0, f"no '{self.cfg.agent_pool or 'Azure Pipelines'}' agent queue in project {project}")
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
    def find_identity(self, display: str) -> str | None:
        try:
            found = self.c.call("GET", f"{self.c.vssps}/_apis/identities", params={
                "searchFilter": "General", "filterValue": display, "queryMembership": "None"}).get("value", [])
        except AzureError:
            found = []
        exact = [i for i in found if display in (i.get("providerDisplayName"), i.get("customDisplayName"))]
        return (exact or found or [{}])[0].get("descriptor")

    def job_scope_limited(self, project: str) -> bool | None:
        """Is 'Limit job authorization scope to current project' on? None = unknown."""
        try:
            data = self.c.call("GET", self.c.proj(project, "build/generalsettings"))
        except AzureError:
            return None
        value = data.get("enforceJobAuthScope")
        return value if isinstance(value, bool) else None

    def job_identities(self, project: str) -> list[tuple[str, str | None]]:
        """Identities whose token the jobs of `project` run with: the project build service when the job
        scope is limited to the project, else the Project Collection Build Service (both when unknown)."""
        out: list[tuple[str, str | None]] = []
        limited = self.job_scope_limited(project)
        if limited is not False:
            display = f"{project} Build Service ({self.cfg.org})"
            descriptor = self.find_identity(display)
            project_id = (self.projects.get(project) or {}).get("id")
            if not descriptor and self.instance_id and project_id:
                # well-known form of a project-scoped build service identity
                descriptor = f"Microsoft.TeamFoundation.ServiceIdentity;{self.instance_id}:Build:{project_id}"
            out.append((display, descriptor))
        if limited is not True:
            display = f"Project Collection Build Service ({self.cfg.org})"
            out.append((display, self.find_identity(display)))
        return out

    def grant_read(self, build_project: str, repo_ref: RepoRef) -> None:
        """Pipelines of build_project must read repo_ref (another project): the job identity needs
        'View project-level information' on that project AND Read on the repository - with only
        the repository permission Git answers TF401019 (repository not found)."""
        if build_project == repo_ref.project:
            return
        repo, project = self.repos.get(repo_ref.path), self.projects.get(repo_ref.project)
        if not (repo and project):
            self.doing(f"grant pipelines of {build_project} read access to {repo_ref.path}")
            return
        for display, descriptor in self.job_identities(build_project):
            what = f"'{display}': view project {repo_ref.project} + Read on {repo_ref.path}"
            if not self.doing(f"grant {what}"):
                continue
            if not descriptor:
                self.warn(f"identity '{display}' not found: add it to the Readers group of project "
                          f"{repo_ref.project} by hand (Project settings > Permissions > Readers > Members)")
                continue
            try:
                self.c.call("POST", self.c.org(f"accesscontrolentries/{PROJECT_NAMESPACE}"), {
                    "token": f"$PROJECT:vstfs:///Classification/TeamProject/{project['id']}", "merge": True,
                    "accessControlEntries": [{"descriptor": descriptor, "allow": PROJECT_VIEW, "deny": 0}]})
                self.c.call("POST", self.c.org(f"accesscontrolentries/{GIT_NAMESPACE}"), {
                    "token": f"repoV2/{project['id']}/{repo['id']}", "merge": True,
                    "accessControlEntries": [{"descriptor": descriptor, "allow": GIT_READ, "deny": 0}]})
            except AzureError as exc:
                self.warn(f"granting {what} failed ({exc}): add '{display}' to the Readers group of project "
                          f"{repo_ref.project} by hand (Project settings > Permissions > Readers > Members)")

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
                                                   "message": REVIEWER_MESSAGE,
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
        self.ensure_pool()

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
        self.authorize_pool()
        self.ensure_defectdojo_groups()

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
            for app in cfg.apps:
                if app.ref.path in self.pending_prs:
                    self.log(f"  ~ {app.name}: runs by itself (CI trigger) when its update PR is merged")
                else:
                    self.queue(app.name)
            for name in [f"sec-{a.name}-full" for a in cfg.apps] + ["cisd-security-selftest"]:
                self.queue(name)
        else:
            self.log("  (disabled in the config)")

        self.log("\nLinks:")
        for link in self.links:
            self.log(f"  {link}")
        self.log("\nNot automated: the compliance audit needs a read-only PAT in the secret variable COMPLIANCE_PAT"
                 " of cisd-security-compliance (docs/compliance.md).")
        self.log("Not automated (see docs/required-template-check.md): Required template check on the"
                 f" environment(s) {', '.join(a.name + '-dev' for a in cfg.apps if a.image) or '-'}"
                 " - they are created by the first deployment run.")
        if self.warnings:
            self.log("\nWarnings:")
            for w in self.warnings:
                self.log(f"  - {w}")
        return 0

# --------------------------------------------------------------------------- #
# --destroy: remove what the quickstart created
# --------------------------------------------------------------------------- #

@dataclasses.dataclass
class Target:
    kind: str           # pr | policy | pipeline | ref | environment | acl | repo | project
    label: str
    delete: Callable[[], None]


class Cleanup(Quickstart):
    """Find everything the quickstart set up, show it, and delete it (only with --apply).

    Always removed (identified by the names / settings the quickstart uses):
      test and update pull requests (abandoned), the branch policies it added,
      its pipelines (with their runs), branches test/security-gate and
      quickstart/update, the envelope tag, the demo environments, and the
      cross-project permissions it granted (only when they are exactly what it set).
    Projects / repositories: only those the quickstart CREATED (.quickstart-state.json),
      or all configured ones with --delete-repos / --delete-projects.
    Pushed files stay in repositories that are kept.
    """

    def __init__(self, *args, delete_repos: bool = False, delete_projects: bool = False,
                 confirm: Callable[[str], bool] | None = None, **kw):
        super().__init__(*args, **kw)
        self.delete_repos, self.delete_projects = delete_repos, delete_projects
        self.confirm = confirm
        self.targets: list[Target] = []

    def add(self, kind: str, label: str, fn: Callable[[], None]) -> None:
        self.targets.append(Target(kind, label, fn))

    def definitions(self, project: str, name: str) -> list[dict]:
        if project not in self.projects:
            return []
        return self.c.call("GET", self.c.proj(project, "build/definitions"),
                           params={"name": name, "includeAllProperties": "true"}).get("value", [])

    # ---------------------------------------------------------------- inventory
    def find_pipelines(self) -> dict[str, int]:
        cfg, sec = self.cfg, self.cfg.security
        sec_repo = self.repos.get(sec.path, {}).get("id")
        wanted: list[tuple[str, str, Callable[[dict], bool]]] = []
        is_security = lambda d: str(d.get("path", "")).startswith("\\security") and (  # noqa: E731
            not sec_repo or (d.get("repository") or {}).get("id") in (sec_repo, None))
        for app in cfg.apps:
            app_repo = self.repos.get(app.ref.path, {}).get("id")
            wanted += [(app.ref.project, f"sec-{app.name}-pr", is_security),
                       (sec.project, f"sec-{app.name}-full", is_security),
                       (app.ref.project, app.name, lambda d, r=app_repo: (
                           (d.get("process") or {}).get("yamlFilename") == "/azure-pipelines.yml"
                           and (not r or (d.get("repository") or {}).get("id") == r)))]
        wanted += [(sec.project, "cisd-security-selftest", is_security),
                   (sec.project, "cisd-security-compliance", is_security)]
        ids: dict[str, int] = {}
        for project, name, ours in wanted:
            for d in self.definitions(project, name):
                if not ours(d):
                    self.warn(f"pipeline {project}/{name} (id {d['id']}) was not created by the quickstart - kept")
                    continue
                ids[name] = d["id"]
                self.add("pipeline", f"pipeline {project}/{name} (id {d['id']}) and its runs",
                         lambda p=project, i=d["id"]: self.delete_pipeline(p, i))
        return ids

    def find_prs_policies_refs(self, pr_ids: set[int]) -> None:
        for app in self.cfg.apps:
            repo = self.repos.get(app.ref.path)
            if not repo:
                continue
            base = self.c.proj(app.ref.project, f"git/repositories/{repo['id']}/pullrequests")
            for branch in (TEST_BRANCH, UPDATE_BRANCH):
                for pr in self.c.call("GET", base, params={"searchCriteria.sourceRefName": f"refs/heads/{branch}",
                                                           "searchCriteria.status": "active"}).get("value", []):
                    self.add("pr", f"abandon pull request !{pr['pullRequestId']} in {app.ref.path} ({branch})",
                             lambda b=base, i=pr["pullRequestId"]: self.c.call("PATCH", f"{b}/{i}", {"status": "abandoned"}))
                tip = self.branch_tip(app.ref, branch)
                if tip:
                    self.add("ref", f"branch {app.ref.path}@{branch}",
                             lambda r=app.ref, n=f"refs/heads/{branch}", t=tip: self.delete_ref(r, n, t))
            policies = self.c.call("GET", self.c.proj(app.ref.project, "git/policy/configurations"),
                                   params={"repositoryId": repo["id"], "refName": "refs/heads/main"}).get("value", [])
            for pol in policies:
                st = pol.get("settings") or {}
                kind = (pol.get("type") or {}).get("id")
                ours = (kind == BUILD_POLICY and (st.get("buildDefinitionId") in pr_ids or st.get("displayName") == "Security gate")) \
                    or (kind == REVIEWER_POLICY and st.get("filenamePatterns") == ["/azure-pipelines.yml"]
                        and st.get("message") == REVIEWER_MESSAGE)
                if ours:
                    what = "Build Validation 'Security gate'" if kind == BUILD_POLICY else "required reviewer on /azure-pipelines.yml"
                    self.add("policy", f"branch policy {what} on {app.ref.path}@main",
                             lambda p=app.ref.project, i=pol["id"]: self.c.call(
                                 "DELETE", self.c.proj(p, f"policy/configurations/{i}")))
        sec = self.cfg.security
        if sec.path in self.repos:
            repo = self.repos[sec.path]
            refs = self.c.call("GET", self.c.proj(sec.project, f"git/repositories/{repo['id']}/refs"),
                               params={"filter": f"tags/{self.cfg.tag}"}).get("value", [])
            for r in refs:
                if r["name"] == f"refs/tags/{self.cfg.tag}":
                    self.add("ref", f"tag {self.cfg.tag} of {sec.path}",
                             lambda n=r["name"], t=r["objectId"]: self.delete_ref(sec, n, t))

    def find_environments(self) -> None:
        for app in self.cfg.apps:
            if not app.image or app.ref.project not in self.projects:
                continue
            name = f"{app.name}-dev"
            envs = self.c.call("GET", self.c.proj(app.ref.project, "distributedtask/environments"), api=PREVIEW,
                               params={"name": name}).get("value", [])
            for env in envs:
                if env.get("name") == name:
                    self.add("environment", f"environment {app.ref.project}/{name}",
                             lambda p=app.ref.project, i=env["id"]: self.c.call(
                                 "DELETE", self.c.proj(p, f"distributedtask/environments/{i}"), api=PREVIEW))

    def find_defectdojo_groups(self) -> None:
        for project in self.cfg.projects:
            info = self.projects.get(project)
            if not info:
                continue
            for g in self.c.call("GET", self.c.proj(project, "distributedtask/variablegroups"),
                                 params={"groupName": DD_GROUP}).get("value", []):
                if g.get("description") != DD_GROUP_NOTE:
                    self.warn(f"variable group {project}/{DD_GROUP} was not created by the quickstart - kept")
                    continue
                self.add("environment", f"variable group {project}/{DD_GROUP}",
                         lambda i=g["id"], pid=info["id"]: self.c.call(
                             "DELETE", self.c.org(f"distributedtask/variablegroups/{i}"), params={"projectIds": pid}))

    def find_acl(self) -> None:
        seen = set()
        for app in self.cfg.apps:
            for build_project, ref in ((app.ref.project, self.cfg.security), (self.cfg.security.project, app.ref)):
                project, repo = self.projects.get(ref.project), self.repos.get(ref.path)
                if build_project == ref.project or not project or (build_project, ref.path) in seen:
                    continue
                seen.add((build_project, ref.path))
                displays = [f"{build_project} Build Service ({self.cfg.org})",
                            f"Project Collection Build Service ({self.cfg.org})"]
                tokens = [(PROJECT_NAMESPACE, f"$PROJECT:vstfs:///Classification/TeamProject/{project['id']}",
                           PROJECT_VIEW, f"view project {ref.project}")]
                if repo:
                    tokens.append((GIT_NAMESPACE, f"repoV2/{project['id']}/{repo['id']}", GIT_READ, f"Read on {ref.path}"))
                for display in displays:
                    descriptor = self.find_identity(display)
                    if not descriptor:
                        continue
                    for ns, token, bit, what in tokens:
                        ace = self.ace(ns, token, descriptor)
                        if ace is None:
                            continue
                        if ace == (bit, 0):
                            self.add("acl", f"permission '{display}': {what}",
                                     lambda n=ns, t=token, d=descriptor: self.c.call(
                                         "DELETE", self.c.org(f"accesscontrolentries/{n}"),
                                         params={"token": t, "descriptors": d}))
                        else:
                            self.warn(f"'{display}' has other permissions on {what.split(' on ')[-1]} "
                                      f"(allow={ace[0]}, deny={ace[1]}) - kept, review it by hand")

    def ace(self, namespace: str, token: str, descriptor: str) -> tuple[int, int] | None:
        acls = self.c.call("GET", self.c.org(f"accesscontrollists/{namespace}"),
                           params={"token": token, "descriptors": descriptor}).get("value", [])
        for acl in acls:
            entry = (acl.get("acesDictionary") or {}).get(descriptor)
            if entry:
                return int(entry.get("allow", 0)), int(entry.get("deny", 0))
        return None

    def find_repos_projects(self) -> None:
        cfg = self.cfg
        doomed_projects = [p for p in cfg.projects if p in self.projects
                           and (self.delete_projects or p in self.state.projects)]
        for ref in [cfg.security] + [a.ref for a in cfg.apps]:
            if ref.path in self.repos and ref.project not in doomed_projects \
                    and (self.delete_repos or ref.path in self.state.repos):
                self.add("repo", f"repository {ref.path} (recycle bin, restorable for 30 days)",
                         lambda r=ref: self.delete_repo(r))
        for name in doomed_projects:
            self.add("project", f"PROJECT {name} with everything in it (restorable for 28 days)",
                     lambda n=name: self.delete_project(n))
        kept = [p for p in cfg.projects if p in self.projects and p not in doomed_projects]
        if kept:
            self.log(f"  (kept: project(s) {', '.join(kept)} existed before the quickstart; use --delete-projects to remove)")
        kept_repos = [r.path for r in [cfg.security] + [a.ref for a in cfg.apps] if r.path in self.repos
                      and r.project not in doomed_projects and not (self.delete_repos or r.path in self.state.repos)]
        if kept_repos:
            self.log(f"  (kept: repositories {', '.join(kept_repos)} with their files; use --delete-repos to remove)")

    # ---------------------------------------------------------------- actions
    def delete_ref(self, ref: RepoRef, name: str, tip: str) -> None:
        repo = self.repos[ref.path]
        self.c.call("POST", self.c.proj(ref.project, f"git/repositories/{repo['id']}/refs"),
                    [{"name": name, "oldObjectId": tip, "newObjectId": ZERO}])

    def delete_pipeline(self, project: str, definition_id: int) -> None:
        url = self.c.proj(project, f"build/definitions/{definition_id}")
        try:
            self.c.call("DELETE", url)
        except AzureError as exc:
            if "retain" not in str(exc).lower():
                raise
            # runs kept by retention leases block the deletion: release them first
            leases = self.c.call("GET", self.c.proj(project, "build/retention/leases"), api=PREVIEW,
                                 params={"definitionId": definition_id}).get("value", [])
            if leases:
                self.c.call("DELETE", self.c.proj(project, "build/retention/leases"), api=PREVIEW,
                            params={"ids": ",".join(str(x["leaseId"]) for x in leases)})
            self.c.call("DELETE", url)

    def delete_repo(self, ref: RepoRef) -> None:
        self.c.call("DELETE", self.c.proj(ref.project, f"git/repositories/{self.repos[ref.path]['id']}"))
        self.state.remove("repo", ref.path)

    def delete_project(self, name: str) -> None:
        op = self.c.call("DELETE", self.c.org(f"projects/{self.projects[name]['id']}"))
        for _ in range(60):
            status = self.c.call("GET", self.c.org(f"operations/{op['id']}")).get("status") if op.get("id") else "succeeded"
            if status == "succeeded":
                break
            if status in ("failed", "cancelled"):
                raise AzureError(0, f"deleting project {name} {status}")
            self.sleep(2)
        self.state.remove("project", name)
        for r in [r for r in self.state.repos if r.startswith(name + "/")]:
            self.state.remove("repo", r)

    # ---------------------------------------------------------------- run
    def run(self) -> int:
        cfg = self.cfg
        self.log(f"Mode: DESTROY {'(APPLY)' if self.apply else '- PREVIEW (read-only, add --apply to delete)'}")
        self.connect()
        self.log("\nLooking for what the quickstart set up...")
        for name in cfg.projects:
            project = self.get_or_none(self.c.org(f"projects/{urllib.parse.quote(name)}"))
            if project:
                self.projects[name] = project
        for ref in [cfg.security] + [a.ref for a in cfg.apps]:
            if ref.project in self.projects:
                repo = self.get_or_none(self.c.proj(ref.project, f"git/repositories/{urllib.parse.quote(ref.repo)}"))
                if repo:
                    self.repos[ref.path] = repo
        pipeline_ids = self.find_pipelines()
        pr_gate_ids = {i for n, i in pipeline_ids.items() if n.endswith("-pr")}
        self.find_prs_policies_refs(pr_gate_ids)
        self.find_environments()
        self.find_defectdojo_groups()
        self.find_acl()
        self.find_repos_projects()

        order = ["pr", "policy", "pipeline", "ref", "environment", "acl", "repo", "project"]
        self.targets.sort(key=lambda t: order.index(t.kind))
        if not self.targets:
            self.log("\nNothing to delete.")
            return 0
        self.log(f"\n{'Deleting' if self.apply else 'Would delete'} ({len(self.targets)}):")
        for t in self.targets:
            self.log(f"  - {t.label}")
        if not self.apply:
            self.log("\nPreview only. Run again with --apply to delete.")
            return 0
        if self.confirm and not self.confirm(cfg.org):
            self.log("Cancelled, nothing deleted.")
            return 1
        self.log("")
        failed = 0
        for t in self.targets:
            try:
                t.delete()
                self.log(f"  - deleted: {t.label}")
            except AzureError as exc:
                failed += 1
                self.warn(f"could not delete {t.label}: {exc}")
        self.log(f"\nDone: {len(self.targets) - failed} deleted, {failed} failed.")
        if self.warnings:
            self.log("\nWarnings:")
            for w in self.warnings:
                self.log(f"  - {w}")
        return 1 if failed else 0


def ask_confirmation(org: str) -> bool:
    answer = input(f"\nThis DELETES the items above. Type the organisation name ({org}) to continue: ")
    return answer.strip() == org


def read_defectdojo_key() -> str:
    key = os.environ.get("DEFECTDOJO_API_KEY", "").strip()
    if not key:
        key = getpass.getpass("DefectDojo API v2 key (input hidden): ").strip()
    if not key:
        raise SystemExit("a DefectDojo API key is required (DEFECTDOJO_API_KEY or prompt)")
    return key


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
    ap.add_argument("--destroy", action="store_true",
                    help="remove what the quickstart set up (preview; with --apply: delete). See Cleanup.")
    ap.add_argument("--delete-repos", action="store_true",
                    help="with --destroy: also delete configured repositories that existed before the quickstart")
    ap.add_argument("--delete-projects", action="store_true",
                    help="with --destroy: also delete configured projects that existed before the quickstart")
    ap.add_argument("--yes", action="store_true", help="with --destroy --apply: do not ask for confirmation")
    args = ap.parse_args(argv)
    if (args.delete_repos or args.delete_projects or args.yes) and not args.destroy:
        ap.error("--delete-repos, --delete-projects and --yes only apply to --destroy")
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
    state = State(state_path(args.config))
    try:
        client = Client(cfg.org, read_pat())
        if args.destroy:
            return Cleanup(cfg, client, args.apply, state=state, delete_repos=args.delete_repos,
                           delete_projects=args.delete_projects,
                           confirm=None if args.yes else ask_confirmation).run()
        return Quickstart(cfg, client, args.apply, state=state).run()
    except AzureError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        if exc.status in (401, 403):
            print("Check that the PAT belongs to this organisation, is not expired, and has the scopes "
                  "listed in --help.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
