#!/usr/bin/env python3
"""Compliance audit: do the application pipelines really use the security modules?

Runs daily in pipelines/compliance-audit.yml (or locally with a PAT) and checks,
through the Azure DevOps REST API, every app in apps/registry.yaml:

  every app
    repository        exists
    pr-gate           sec-<app>-pr exists and is a REQUIRED Build Validation policy
                      on the default branch
    full-scan         sec-<app>-full exists; result of its last run
  pipeline: managed
    ci-scan           sec-<app>-ci exists
  pipeline: envelope
    pipeline-file     /azure-pipelines.yml exists on the default branch, extends
                      templates/envelope.yml@security, the `security` resource is
                      cisd-security at an allowed ref, appName is this app
    pipeline          a pipeline of the app project runs that file
    expanded-yaml     the expanded YAML (preview API) contains security_source and
                      security_image, an allowed CISD_ENVELOPE_VERSION, every other
                      stage depends on security_source and every deployment job
                      runs after security_image
    last-run          last completed run on the default branch is recent and ran
                      the security stages (telemetry: their result and duration)
    reviewer-policy   changes to /azure-pipelines.yml need the security group
    pipeline-changes  recent commits to the pipeline file (information)
  projects in policies/compliance.yaml
    unregistered      repositories nobody onboarded (new repos are caught here)
  policies/switches.yaml
    switches          kill switches in effect (information)

    # locally, with a PAT that can read code, builds and policies:
    AZURE_DEVOPS_EXT_PAT=... python scripts/compliance_audit.py --org https://dev.azure.com/acme

Exit code: 0 no error, 1 at least one error (or warning with --fail-on warning),
2 configuration / connection problem.

NOTE: uses documented REST APIs (api-version 7.1) but has not been run against
a real organisation yet; the logic is covered by tests with a fake API.
"""
from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Protocol

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_pipelines as gen  # noqa: E402
import security_gate as gate  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
API_VERSION = "7.1"
BUILD_POLICY = "0609b952-1397-4640-95ec-e00a01b2c241"
REQUIRED_REVIEWERS_POLICY = "fd2167ab-b0be-447a-8ec8-39368250530e"
ENVELOPE_TEMPLATE = "templates/envelope.yml@security"
SECURITY_STAGES = ("security_source", "security_image")
OK_RESULTS = ("succeeded", "succeededwithissues")
SEVERITIES = ("error", "warning", "info")


class NotFound(Exception):
    pass


class ApiError(Exception):
    pass


# --------------------------------------------------------------------------- #
# Azure DevOps access
# --------------------------------------------------------------------------- #
class Api(Protocol):
    def repositories(self, project: str) -> list[dict]: ...
    def file(self, project: str, repo_id: str, path: str, branch: str) -> str: ...
    def definitions(self, project: str, name: str | None = None, repository_id: str | None = None) -> list[dict]: ...
    def preview(self, project: str, definition_id: int) -> str: ...
    def latest_build(self, project: str, definition_id: int, branch: str | None) -> dict | None: ...
    def timeline(self, project: str, build_id: int) -> list[dict]: ...
    def policies(self, project: str, repo_id: str, branch: str) -> list[dict]: ...
    def commits(self, project: str, repo_id: str, path: str, branch: str, since: dt.datetime) -> list[dict]: ...


class RestApi:
    """Minimal Azure DevOps REST client (urllib, no extra dependency)."""

    def __init__(self, org_url: str, token: str, bearer: bool):
        self.org = org_url.rstrip("/")
        # the pipeline job token (bearer) is usually limited to the repositories its YAML
        # references ("Protect access to repositories in YAML pipelines") and to its project
        self.job_token = bearer
        if bearer:
            self.auth = f"Bearer {token}"
        else:
            self.auth = "Basic " + base64.b64encode(f":{token}".encode()).decode()

    def url(self, project: str, path: str, params: dict[str, Any] | None = None, api_version: str = API_VERSION) -> str:
        query = {**(params or {}), "api-version": api_version}
        query = {k: v for k, v in query.items() if v is not None}
        return f"{self.org}/{urllib.parse.quote(project)}/_apis/{path}?{urllib.parse.urlencode(query)}"

    def _call(self, method: str, url: str, body: Any = None) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": self.auth, "Accept": "application/json", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise NotFound(url) from exc
            detail = exc.read().decode(errors="replace")[:300]
            raise ApiError(f"{method} {url} -> HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise ApiError(f"{method} {url} -> {exc.reason}") from exc

    def get(self, project: str, endpoint: str, /, **params: Any) -> Any:
        # positional-only: query parameters such as `path=` (items API) must not collide
        return self._call("GET", self.url(project, endpoint, params))

    def repositories(self, project: str) -> list[dict]:
        return self.get(project, "git/repositories").get("value", [])

    def file(self, project: str, repo_id: str, path: str, branch: str) -> str:
        data = self.get(project, f"git/repositories/{repo_id}/items", path=path, includeContent="true",
                        **{"versionDescriptor.version": branch, "versionDescriptor.versionType": "branch",
                           "$format": "json"})
        return data.get("content", "")

    def definitions(self, project: str, name: str | None = None, repository_id: str | None = None) -> list[dict]:
        params: dict[str, Any] = {"name": name, "includeAllProperties": "true"}
        if repository_id:
            params.update(repositoryId=repository_id, repositoryType="TfsGit")
        return self.get(project, "build/definitions", **params).get("value", [])

    def preview(self, project: str, definition_id: int) -> str:
        url = self.url(project, f"pipelines/{definition_id}/preview")
        return self._call("POST", url, {"previewRun": True}).get("finalYaml", "")

    def latest_build(self, project: str, definition_id: int, branch: str | None) -> dict | None:
        builds = self.get(project, "build/builds", definitions=definition_id, branchName=branch,
                          statusFilter="completed", queryOrder="finishTimeDescending", **{"$top": 1}).get("value", [])
        return builds[0] if builds else None

    def timeline(self, project: str, build_id: int) -> list[dict]:
        return self.get(project, f"build/builds/{build_id}/timeline").get("records", [])

    def policies(self, project: str, repo_id: str, branch: str) -> list[dict]:
        return self.get(project, "git/policy/configurations", repositoryId=repo_id,
                        refName=f"refs/heads/{branch}").get("value", [])

    def commits(self, project: str, repo_id: str, path: str, branch: str, since: dt.datetime) -> list[dict]:
        return self.get(project, f"git/repositories/{repo_id}/commits", **{
            "searchCriteria.itemPath": path, "searchCriteria.itemVersion.version": branch,
            "searchCriteria.fromDate": since.isoformat(), "$top": 20}).get("value", [])


# --------------------------------------------------------------------------- #
# Audit
# --------------------------------------------------------------------------- #
@dataclasses.dataclass
class Finding:
    app: str
    check: str
    severity: str
    message: str


@dataclasses.dataclass
class ComplianceConfig:
    projects: list[str]
    ignore_repos: set[str]
    allowed_refs: list[str]
    allowed_versions: list[str]
    pipeline_path: str
    reviewer_group: str
    max_days_since_last_run: int


def load_config(path: Path) -> ComplianceConfig:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if raw.get("version") != 1:
        raise gen.RegistryError(f"{path}: unsupported version {raw.get('version')!r} (expected 1)")
    return ComplianceConfig(
        projects=[str(p) for p in raw.get("projects") or []],
        ignore_repos={str(r).lower() for r in raw.get("ignore_repos") or []},
        allowed_refs=[str(r) for r in raw.get("allowed_envelope_refs") or []],
        allowed_versions=[str(v) for v in raw.get("allowed_envelope_versions") or []],
        pipeline_path=str(raw.get("pipeline_path") or "/azure-pipelines.yml"),
        reviewer_group=str(raw.get("pipeline_reviewer_group") or ""),
        max_days_since_last_run=int(raw.get("max_days_since_last_run") or 14),
    )


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


def _variables(node: Any) -> dict[str, str]:
    """Variables of a pipeline/stage node, in list or mapping form."""
    out: dict[str, str] = {}
    if isinstance(node, dict):
        out.update({str(k): str(v) for k, v in node.items() if not isinstance(v, (dict, list))})
    elif isinstance(node, list):
        for v in node:
            if isinstance(v, dict) and "name" in v:
                out[str(v["name"])] = str(v.get("value", ""))
    return out


def _parse_time(value: str | None) -> dt.datetime | None:
    """Azure DevOps times are UTC, e.g. 2026-12-04T10:15:30.1234567Z (7 fraction digits)."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?", value or "")
    if not m:
        return None
    micro = int((m.group(2) or "0").ljust(6, "0")[:6])
    return dt.datetime.fromisoformat(m.group(1)).replace(microsecond=micro, tzinfo=dt.timezone.utc)


def check_pipeline_file(content: str, app: gen.App, security: gen.SecurityRepo, cfg: ComplianceConfig) -> list[str]:
    """Problems in the app's azure-pipelines.yml (raw, before expansion)."""
    try:
        data = yaml.safe_load(content) or {}
    except yaml.YAMLError as exc:
        return [f"not valid YAML: {exc}"]
    if not isinstance(data, dict):
        return ["not a pipeline definition"]
    problems = []
    extends = data.get("extends") or {}
    if extends.get("template") != ENVELOPE_TEMPLATE:
        problems.append(f"must extend {ENVELOPE_TEMPLATE} (found: {extends.get('template') or 'no extends'})")
    if top_level := sorted(set(data) & {"stages", "jobs", "steps"}):
        problems.append(f"defines {', '.join(top_level)} outside the envelope")
    repos = ((data.get("resources") or {}).get("repositories")) or []
    sec = next((r for r in repos if isinstance(r, dict) and r.get("repository") == "security"), None)
    expected_name = f"{security.project}/{security.repository}".lower()
    if not sec:
        problems.append("no repository resource with alias 'security'")
    else:
        name = str(sec.get("name") or "").lower()
        if name != expected_name and not (app.project.lower() == security.project.lower() and name == security.repository.lower()):
            problems.append(f"resource 'security' points to {sec.get('name')!r}, expected {expected_name!r}")
        if str(sec.get("type") or "git") != "git":
            problems.append("resource 'security' must be of type git (Azure Repos)")
        if sec.get("ref") not in cfg.allowed_refs:
            problems.append(f"resource 'security' ref {sec.get('ref')!r} is not an allowed envelope release {cfg.allowed_refs}")
    app_name = (extends.get("parameters") or {}).get("appName")
    if app_name != app.name:
        problems.append(f"appName is {app_name!r}, expected {app.name!r}")
    return problems


def check_final_yaml(final_yaml: str, cfg: ComplianceConfig) -> tuple[list[str], list[str]]:
    """(errors, warnings) of the expanded pipeline returned by the preview API."""
    try:
        data = yaml.safe_load(final_yaml) or {}
    except yaml.YAMLError as exc:
        return [f"expanded YAML cannot be parsed: {exc}"], []
    errors: list[str] = []
    warnings: list[str] = []
    stages = [s for s in data.get("stages") or [] if isinstance(s, dict)]
    names = [str(s.get("stage")) for s in stages]
    for required in SECURITY_STAGES:
        if required not in names:
            errors.append(f"expanded pipeline has no stage {required}")
    if errors:
        return errors, warnings

    variables = {**_variables(data.get("variables")),
                 **_variables(stages[names.index("security_source")].get("variables"))}
    version = variables.get("CISD_ENVELOPE_VERSION")
    if version not in cfg.allowed_versions:
        errors.append(f"envelope version {version!r} is not allowed {cfg.allowed_versions}")
    if _as_list(stages[names.index("security_source")].get("dependsOn")):
        errors.append("security_source must not depend on other stages")

    after_image: set[str] = {"security_image"}
    for stage in stages:
        name = str(stage.get("stage"))
        deps = _as_list(stage.get("dependsOn"))
        if name in SECURITY_STAGES:
            continue
        if "security_source" not in deps:
            errors.append(f"stage {name} does not depend on security_source")
        if after_image & set(deps):
            after_image.add(name)
        for job in stage.get("jobs") or []:
            if isinstance(job, dict) and job.get("deployment") and name not in after_image:
                errors.append(f"deployment job {job['deployment']} in stage {name} runs before security_image")
    return errors, warnings


def _policy_type(p: dict) -> str:
    return str((p.get("type") or {}).get("id") or "").lower()


def audit_app(api: Api, app: gen.App, registry: gen.Registry, cfg: ComplianceConfig,
              now: dt.datetime) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    telemetry: dict[str, Any] = {"app": app.name, "pipeline_type": app.pipeline}

    def add(check: str, severity: str, message: str) -> None:
        findings.append(Finding(app.name, check, severity, message))

    repo = next((r for r in api.repositories(app.project) if r.get("name", "").lower() == app.repository.lower()), None)
    if not repo:
        hint = (" - the audit runs with the pipeline's job token, which only reaches repositories its YAML "
                "references when 'Protect access to repositories in YAML pipelines' is on: give it a PAT in the "
                "secret variable COMPLIANCE_PAT (docs/compliance.md)") if getattr(api, "job_token", False) else ""
        add("repository", "error", f"repository {app.repo_path} not found (or the audit cannot read it){hint}")
        return findings, telemetry
    repo_id = repo["id"]
    branch = app.default_branch

    # --- security-owned pipelines ---------------------------------------------
    pr_defs = api.definitions(app.project, name=app.pipeline_name("pr"))
    pr_def = pr_defs[0] if pr_defs else None
    policies = api.policies(app.project, repo_id, branch)
    if not pr_def:
        add("pr-gate", "error", f"pipeline {app.pipeline_name('pr')} not found in project {app.project}")
    else:
        build = [p for p in policies if _policy_type(p) == BUILD_POLICY
                 and int((p.get("settings") or {}).get("buildDefinitionId") or 0) == int(pr_def["id"])]
        if not build:
            add("pr-gate", "error", f"no Build Validation policy on {branch} runs {app.pipeline_name('pr')}")
        elif not any(p.get("isEnabled") and p.get("isBlocking") for p in build):
            add("pr-gate", "error", f"the Build Validation policy for {app.pipeline_name('pr')} is disabled or optional")

    sec_project = registry.security.project
    for mode in [m for m in ("full", "ci") if m in app.modes]:
        defs = api.definitions(sec_project, name=app.pipeline_name(mode))
        if not defs:
            add(f"{mode}-scan", "error", f"pipeline {app.pipeline_name(mode)} not found in project {sec_project}")
            continue
        last = api.latest_build(sec_project, int(defs[0]["id"]), None)
        result = (last or {}).get("result")
        telemetry[f"{mode}_scan"] = {"result": result, "finished": (last or {}).get("finishTime")}
        if not last:
            add(f"{mode}-scan", "warning", f"{app.pipeline_name(mode)} has never completed a run")
        elif str(result).lower() not in OK_RESULTS:
            add(f"{mode}-scan", "warning", f"last run of {app.pipeline_name(mode)} {result} ({last.get('finishTime')})")

    if app.pipeline != "envelope":
        return findings, telemetry

    # --- the app's own pipeline -----------------------------------------------
    try:
        content = api.file(app.project, repo_id, cfg.pipeline_path, branch)
    except NotFound:
        add("pipeline-file", "error", f"{cfg.pipeline_path} not found on {branch}")
        content = None
    if content is not None:
        for problem in check_pipeline_file(content, app, registry.security, cfg):
            add("pipeline-file", "error", problem)

    path = cfg.pipeline_path.lstrip("/")
    defs = [d for d in api.definitions(app.project, repository_id=repo_id)
            if str(((d.get("process") or {}).get("yamlFilename")) or "").lstrip("/") == path]
    if not defs:
        add("pipeline", "error", f"no pipeline of project {app.project} runs {cfg.pipeline_path} of {app.repository}")
    for d in defs:
        try:
            errors, warnings = check_final_yaml(api.preview(app.project, int(d["id"])), cfg)
        except (ApiError, NotFound) as exc:
            add("expanded-yaml", "warning", f"preview of pipeline {d.get('name')} failed: {exc}")
            errors, warnings = [], []
        for e in errors:
            add("expanded-yaml", "error", f"{d.get('name')}: {e}")
        for w in warnings:
            add("expanded-yaml", "warning", f"{d.get('name')}: {w}")

        last = api.latest_build(app.project, int(d["id"]), f"refs/heads/{branch}")
        if not last:
            add("last-run", "warning", f"pipeline {d.get('name')} never completed a run on {branch}")
            continue
        finished = _parse_time(last.get("finishTime"))
        if finished and (now - finished).days > cfg.max_days_since_last_run:
            add("last-run", "warning", f"last run of {d.get('name')} on {branch} is {(now - finished).days} days old")
        records = {str(r.get("identifier") or r.get("name")): r for r in api.timeline(app.project, int(last["id"]))
                   if r.get("type") == "Stage"}
        run_info: dict[str, Any] = {"run_id": last.get("id"), "finished": last.get("finishTime"), "stages": {}}
        for stage in SECURITY_STAGES:
            rec = records.get(stage)
            if not rec:
                add("last-run", "error", f"run {last.get('id')} of {d.get('name')} on {branch} did not run {stage}")
                continue
            start, end = _parse_time(rec.get("startTime")), _parse_time(rec.get("finishTime"))
            run_info["stages"][stage] = {"result": rec.get("result"),
                                         "seconds": int((end - start).total_seconds()) if start and end else None}
            if str(rec.get("result")).lower() not in OK_RESULTS:
                add("last-run", "warning", f"{stage} {rec.get('result')} in run {last.get('id')} of {d.get('name')} on {branch}")
        telemetry.setdefault("runs", []).append(run_info)

    reviewers = [p for p in policies if _policy_type(p) == REQUIRED_REVIEWERS_POLICY and p.get("isEnabled")
                 and p.get("isBlocking")
                 and any(cfg.pipeline_path.lower() == str(f).lower() for f in (p.get("settings") or {}).get("filenamePatterns") or [])]
    if not reviewers:
        add("reviewer-policy", "error", f"no blocking required-reviewer policy on {cfg.pipeline_path} ({branch})")

    since = now - dt.timedelta(days=30)
    for c in api.commits(app.project, repo_id, cfg.pipeline_path, branch, since):
        author = (c.get("author") or {}).get("name", "?")
        add("pipeline-changes", "info", f"{cfg.pipeline_path} changed {str((c.get('author') or {}).get('date', ''))[:10]} "
            f"by {author}: {str(c.get('comment', '')).splitlines()[0][:80] if c.get('comment') else ''} ({str(c.get('commitId', ''))[:8]})")
    return findings, telemetry


def audit_unregistered(api: Api, registry: gen.Registry, cfg: ComplianceConfig) -> list[Finding]:
    registered = {a.repo_path.lower() for a in registry.apps}
    out = []
    for project in cfg.projects:
        for repo in api.repositories(project):
            key = f"{project}/{repo.get('name', '')}".lower()
            if repo.get("isDisabled") or key in registered or key in cfg.ignore_repos:
                continue
            out.append(Finding("-", "unregistered", "error",
                               f"repository {project}/{repo.get('name')} is not in apps/registry.yaml "
                               "(onboard it or add it to ignore_repos in policies/compliance.yaml)"))
    return out


def audit_switches(registry: gen.Registry, today: dt.date) -> list[Finding]:
    known_tools = gate.discover_tools(ROOT / "tools")
    active, expired = gate.load_switches(ROOT / "policies" / "switches.yaml", today, known_tools=known_tools,
                                         known_apps=[a.name for a in registry.apps])
    out = [Finding(s.app or "*", "switches", "info", f"{s.ref}: {s.reason} (approved by {s.approved_by})") for s in active]
    out += [Finding(s.app or "*", "switches", "warning", f"expired switch still in the file: {s.ref}") for s in expired]
    return out


def run_audit(api: Api, registry: gen.Registry, cfg: ComplianceConfig, now: dt.datetime,
              apps: list[str] | None = None) -> dict[str, Any]:
    findings: list[Finding] = []
    telemetry = []
    for app in registry.apps:
        if apps and app.name not in apps:
            continue
        try:
            f, t = audit_app(api, app, registry, cfg, now)
        except ApiError as exc:
            f, t = [Finding(app.name, "api", "error", str(exc))], {"app": app.name}
        findings += f
        telemetry.append(t)
    if not apps and getattr(api, "job_token", False):
        findings.append(Finding("-", "unregistered", "warning",
                                "not checked: the pipeline's job token cannot list every repository of a project "
                                "- set the secret variable COMPLIANCE_PAT (docs/compliance.md)"))
    elif not apps:
        try:
            findings += audit_unregistered(api, registry, cfg)
        except ApiError as exc:
            findings.append(Finding("-", "unregistered", "error", str(exc)))
    findings += audit_switches(registry, now.date())
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    return {"generated": now.isoformat(timespec="seconds"), "counts": counts,
            "findings": [dataclasses.asdict(f) for f in findings], "telemetry": telemetry}


def render_markdown(report: dict[str, Any]) -> str:
    c = report["counts"]
    lines = [f"## Security compliance audit: {c['error']} error(s), {c['warning']} warning(s)", "",
             f"Generated {report['generated']}", ""]
    for severity in SEVERITIES:
        rows = [f for f in report["findings"] if f["severity"] == severity]
        if not rows:
            continue
        lines += [f"### {severity.capitalize()} ({len(rows)})", "", "| App | Check | Detail |", "|---|---|---|"]
        lines += [f"| {f['app']} | {f['check']} | {str(f['message']).replace('|', '/')} |" for f in rows]
        lines.append("")
    runs = [(t["app"], r) for t in report["telemetry"] for r in t.get("runs", [])]
    if runs:
        lines += ["### Last runs of the app pipelines", "", "| App | Run | Source | Image |", "|---|---|---|---|"]
        for app, r in runs:
            cells = []
            for stage in SECURITY_STAGES:
                s = r["stages"].get(stage) or {}
                cells.append(f"{s.get('result', '-')} ({s.get('seconds', '-')}s)" if s else "-")
            lines.append(f"| {app} | {r['run_id']} | {cells[0]} | {cells[1]} |")
        lines.append("")
    if not report["findings"]:
        lines.append("Everything is compliant.")
    return "\n".join(lines) + "\n"


def _secret(name: str) -> str:
    value = os.environ.get(name, "").strip()
    # an undefined pipeline variable stays literal: AZURE_DEVOPS_EXT_PAT=$(COMPLIANCE_PAT)
    return "" if value.startswith("$(") else value


def make_api(org: str) -> RestApi:
    """A PAT (read-only service account) is preferred: the job token cannot see every repository."""
    pat = _secret("AZURE_DEVOPS_EXT_PAT")
    if pat:
        print("[compliance] authenticating with the PAT (AZURE_DEVOPS_EXT_PAT / COMPLIANCE_PAT)")
        return RestApi(org, pat, bearer=False)
    token = _secret("SYSTEM_ACCESSTOKEN")
    if token:
        raw = os.environ.get("AZURE_DEVOPS_EXT_PAT", "")
        why = ("COMPLIANCE_PAT is not defined for this run (the macro stayed literal): check the variable name "
               "and that it belongs to THIS pipeline or to a variable group linked to it"
               if raw.strip().startswith("$(") else
               "no PAT received (AZURE_DEVOPS_EXT_PAT is empty)" if "AZURE_DEVOPS_EXT_PAT" in os.environ else
               "AZURE_DEVOPS_EXT_PAT is not mapped (pipelines/compliance-audit.yml on the default branch is older)")
        print(f"[compliance] authenticating with the pipeline job token - results are limited: {why} "
              "(docs/compliance.md)")
        return RestApi(org, token, bearer=True)
    raise SystemExit("set AZURE_DEVOPS_EXT_PAT (PAT) or SYSTEM_ACCESSTOKEN (pipeline job token)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--org", required=True, help="https://dev.azure.com/<org>")
    ap.add_argument("--registry", type=Path, default=ROOT / "apps" / "registry.yaml")
    ap.add_argument("--config", type=Path, default=ROOT / "policies" / "compliance.yaml")
    ap.add_argument("--app", action="append", help="audit only these apps (skips the unregistered check)")
    ap.add_argument("--out", type=Path, default=Path("compliance-report"), help="output directory")
    ap.add_argument("--fail-on", choices=("error", "warning", "never"), default="error")
    args = ap.parse_args(argv)
    try:
        registry = gen.load_registry(args.registry, gate.discover_tools(ROOT / "tools"))
        cfg = load_config(args.config)
    except (gen.RegistryError, gate.GateConfigError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    report = run_audit(make_api(args.org), registry, cfg, dt.datetime.now(dt.timezone.utc), args.app)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "compliance-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    md = render_markdown(report)
    (args.out / "compliance-report.md").write_text(md, encoding="utf-8")
    print(md)
    if os.environ.get("TF_BUILD", "").lower() == "true":
        for f in report["findings"]:
            if f["severity"] in ("error", "warning"):
                msg = f"[compliance] {f['app']} {f['check']}: {f['message']}".replace("\n", " ")
                print(f"##vso[task.logissue type={f['severity']}]{msg}")
        print(f"##vso[task.uploadsummary]{(args.out / 'compliance-report.md').resolve()}")
    c = report["counts"]
    if args.fail_on == "error" and c["error"] or args.fail_on == "warning" and (c["error"] or c["warning"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
