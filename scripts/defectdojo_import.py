#!/usr/bin/env python3
"""Send the raw scanner reports of a security job to DefectDojo (central findings store).

Runs in the security jobs right after the gate (modules/steps/gate.yml), in the
SAME job as the scan, so an app team cannot alter the reports in between.
Never changes the gate decision: on any problem it prints a warning and exits 1,
and the pipeline step is `continueOnError` (the run shows "partially succeeded").

Model in DefectDojo (created on first import, auto_create_context):
  product type  defectdojo.product_type of apps/registry.yaml (default cisd-security)
  product       the app (name in the registry)
  engagement    the default branch, e.g. "main": the current state of what is merged
  test          one per tool (gitleaks, semgrep, trivy, trivy-image, ...)

Which runs are imported:
  full scans, and push / CI scans OF THE DEFAULT BRANCH. Pull requests and feature
  branches are not imported (their findings are not merged yet).

Keeping DefectDojo in sync (reimport, close_old_findings):
  a report that covers everything (TOOL_SCOPE=full, or a full history / non
  diff-aware run) closes the findings it no longer contains; a partial report
  (gitleaks on a push range, diff-aware semgrep) only adds findings. Reports of
  scanners that failed are never imported (they could close findings wrongly).

Context added after each import (the parsers only know the report itself):
  product     description with the Azure DevOps project / repository, tags
  engagement  branch, commit, build id, repository, link to the latest run
  finding     tags gate-blocking | gate-warning | gate-info | gate-suppressed and
              target-source | target-image (updated on every run), and ONE note when
              the finding is first seen: gate decision and policy, links to the file
              at the scanned commit, the commit and the pipeline run, the exception
              that suppresses it, how to request one.
  Run-specific data goes to tags / notes / engagement, never into the finding text,
  so DefectDojo's deduplication is not disturbed.

Configuration comes ONLY from cisd-security (registry `defectdojo` block in
$CISD_CONFIG_DIR), never from pipeline variables: an app pipeline must not be able to
redirect the API key to another server. The key itself is the secret variable
DEFECTDOJO_API_KEY of the variable group named in the registry.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_pipelines as gen  # noqa: E402
import security_gate as gate  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCAN_TYPES = {"gitleaks": "Gitleaks Scan", "semgrep": "Semgrep JSON Report", "trivy": "Trivy Scan",
                      "sarif": "SARIF"}


def env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    return "" if value.startswith("$(") else value          # undefined pipeline macro


def in_azure() -> bool:
    return env("TF_BUILD").lower() == "true"


def warn(msg: str) -> None:
    if in_azure():
        print(f"##vso[task.logissue type=warning][defectdojo] {msg}")
    else:
        print(f"WARNING: {msg}", file=sys.stderr)


def multipart(fields: dict[str, str], file_field: str, file_name: str, content: bytes) -> tuple[bytes, str]:
    boundary = f"----cisd{uuid.uuid4().hex}"
    out = bytearray()
    for key, value in fields.items():
        out += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n{value}\r\n").encode()
    out += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; filename=\"{file_name}\"\r\n"
            "Content-Type: application/json\r\n\r\n").encode()
    out += content + f"\r\n--{boundary}--\r\n".encode()
    return bytes(out), f"multipart/form-data; boundary={boundary}"


def post_reimport(url: str, key: str, fields: dict[str, str], report: Path, verify_tls: bool) -> dict:
    body, ctype = multipart(fields, "file", report.name, report.read_bytes())
    req = urllib.request.Request(f"{url}/api/v2/reimport-scan/", data=body, method="POST",
                                 headers={"Authorization": f"Token {key}", "Content-Type": ctype,
                                          "Accept": "application/json"})
    context = None if verify_tls else ssl._create_unverified_context()  # noqa: S323 - opt-in for test instances
    with urllib.request.urlopen(req, timeout=180, context=context) as resp:
        text = resp.read().decode() or "{}"
    return json.loads(text)


class Dojo:
    """Minimal JSON client for the enrichment calls."""

    def __init__(self, url: str, key: str, verify_tls: bool):
        self.url, self.key = url, key
        self.context = None if verify_tls else ssl._create_unverified_context()  # noqa: S323

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"{self.url}/api/v2/{path}", data=data, method=method, headers={
            "Authorization": f"Token {self.key}", "Accept": "application/json", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60, context=self.context) as resp:
            return json.loads(resp.read().decode() or "{}")

    def all(self, path: str) -> list[dict]:
        out, page = [], f"{path}{'&' if '?' in path else '?'}limit=500"
        while page:
            data = self.call("GET", page)
            out += data.get("results", [])
            nxt = data.get("next")
            page = nxt.split("/api/v2/", 1)[1] if nxt else None
        return out


GATE_TAGS = ("gate-blocking", "gate-warning", "gate-info", "gate-suppressed")
NOTE_MARK = "[cisd-security]"


class Links:
    def __init__(self, repo_url: str, commit: str):
        self.repo, self.commit = repo_url, commit
        collection = env("SYSTEM_COLLECTIONURI").rstrip("/")
        project = env("SYSTEM_TEAMPROJECT")
        build = env("BUILD_BUILDID")
        self.run = (f"{collection}/{urllib.parse.quote(project)}/_build/results?buildId={build}"
                    if collection and project and build else "")

    def file(self, path: str | None, line: int | None) -> str:
        if not (self.repo and path) or path.startswith(("/", "sha256:")) or "://" in path:
            return ""
        url = f"{self.repo}?path=/{urllib.parse.quote(path.lstrip('./'))}"
        if self.commit:
            url += f"&version=GC{self.commit}"
        if line:
            url += f"&line={line}&lineEnd={line}&lineStartColumn=1&lineEndColumn=1&lineStyle=plain"
        return url + "&_a=contents"

    def commit_url(self) -> str:
        return f"{self.repo}/commit/{self.commit}" if self.repo and self.commit else ""


def match(dd: dict, candidates: list[dict]) -> dict | None:
    """The gate finding (gate-result.json) a DefectDojo finding comes from."""
    ids = {str(dd.get("vuln_id_from_tool") or "").lower()} | {
        str(v.get("vulnerability_id") if isinstance(v, dict) else v).lower() for v in dd.get("vulnerability_ids") or []}
    title = str(dd.get("title") or "").lower()
    path, line = str(dd.get("file_path") or ""), dd.get("line")
    best, best_score = None, 0
    for g in candidates:
        score = 0
        if g.get("path") and path and g["path"].lstrip("./") == path.lstrip("./"):
            score += 2
        if line and g.get("line") == line:
            score += 2
        rule = str(g.get("rule_id") or "").lower()
        if rule and (rule in ids or rule in title):
            score += 3
        if g.get("package") and str(dd.get("component_name") or "") == g["package"]:
            score += 1
        if score > best_score:
            best, best_score = g, score
    return best if best_score >= 3 else None


def note_text(app: str, tool: str, target: str, mode: str, gate_finding: dict | None, policy, links: Links,
              dd: dict) -> str:
    status = (gate_finding or {}).get("status", "unknown")
    meaning = {"blocking": "BLOCKS merges and deployments until fixed or excepted",
               "warning": "reported as a warning, does not block",
               "info": "informational, does not block",
               "suppressed": "suppressed by an approved exception or switch"}.get(status, "not matched to a gate result")
    lines = [f"{NOTE_MARK} first seen by {tool} ({target} scan, {mode}) of {app}",
             f"Gate decision: {status.upper()} - {meaning}"]
    if policy is not None:
        lines.append(f"Policy for {tool}: fail on {', '.join(sorted(policy.fail_on)) or '-'}; "
                     f"warn on {', '.join(sorted(policy.warn_on)) or '-'}")
    if gate_finding and gate_finding.get("exception_ref"):
        lines.append(f"Exception: {gate_finding['exception_ref']}")
    file_link = links.file(dd.get("file_path"), dd.get("line"))
    if file_link:
        lines.append(f"Code: {file_link}")
    if links.commit_url():
        lines.append(f"Commit: {links.commit_url()}")
    if links.run:
        lines.append(f"Pipeline run: {links.run}")
    lines.append("False positive or accepted risk: request a time-boxed exception in cisd-security "
                 "(policies/exceptions/<app>.yaml) with the fingerprint from gate-result.json "
                 "(artifact security-reports-*) - see docs/security-gates.md")
    return "\n".join(lines)


def enrich(api: Dojo, result: dict, app: gen.App, tool: str, target: str, mode: str, links: Links,
           gate_findings: list[dict], policy) -> int:
    """Context on engagement and findings of one imported test; returns the number of findings updated."""
    test_id = result.get("test_id") or result.get("test")
    engagement_id = result.get("engagement_id")
    if engagement_id:
        api.call("PATCH", f"engagements/{engagement_id}/", {
            "branch_tag": app.default_branch, "commit_hash": links.commit or None, "build_id": env("BUILD_BUILDID") or None,
            "source_code_management_uri": links.repo or None,
            "description": f"Current state of {app.default_branch} of {app.repo_path}, kept in sync by cisd-security."
                           + (f" Latest run: {links.run}" if links.run else "")})
    if not test_id:
        return 0
    candidates = [g for g in gate_findings if g.get("tool") == tool]
    updated = 0
    for dd in api.all(f"findings/?test={test_id}"):
        g = match(dd, candidates)
        status = (g or {}).get("status")
        tags = [t for t in dd.get("tags") or [] if t not in GATE_TAGS and not t.startswith("target-")]
        tags += [f"target-{target}"] + ([f"gate-{status}"] if status in ("blocking", "warning", "info", "suppressed") else [])
        if sorted(tags) != sorted(dd.get("tags") or []):
            api.call("PATCH", f"findings/{dd['id']}/", {"tags": tags})
            updated += 1
        if not dd.get("notes"):
            api.call("POST", f"findings/{dd['id']}/notes/",
                     {"entry": note_text(app.name, tool, target, mode, g, policy, links, dd)})
    return updated


def describe_product(api: Dojo, product_id: int, app: gen.App, repo_url: str) -> None:
    api.call("PATCH", f"products/{product_id}/", {
        "description": f"{app.name}: Azure DevOps project {app.project}, repository {app.repository}"
                       + (f" ({repo_url})" if repo_url else "")
                       + f". Default branch {app.default_branch}. Findings are sent by the cisd-security pipeline "
                         "modules; the tags gate-* show the gate decision of the latest scan.",
        "tags": ["cisd-security", f"azdo-{app.project}".replace(" ", "-").lower()],
    })


def tool_report_complete(tool_env: dict[str, str]) -> bool:
    scope = tool_env.get("TOOL_SCOPE", "full")
    if scope == "history":
        return env("SCAN_HISTORY_RANGE") in ("", "none")
    if scope == "baseline":
        return env("SCAN_BASELINE_SHA") in ("", "none")
    return True


def main() -> int:
    config_dir = Path(env("CISD_CONFIG_DIR") or ROOT)
    tools_dir = Path(env("SEC_DIR") or ROOT) / "tools"
    try:
        registry = gen.load_registry(config_dir / "apps" / "registry.yaml", gate.discover_tools(tools_dir))
    except (gen.RegistryError, gate.GateConfigError) as exc:
        warn(f"cannot read the registry: {exc}")
        return 1
    dd = registry.defectdojo
    if not dd.enabled:
        print("[defectdojo] disabled in apps/registry.yaml - nothing sent")
        return 0

    app = registry.app(env("APP_NAME"))
    if app is None:
        warn(f"unknown app {env('APP_NAME')!r}")
        return 1
    mode, target = env("SCAN_MODE"), env("SCAN_TARGET") or "source"
    ref = env("APP_REF")
    default_ref = f"refs/heads/{app.default_branch}"
    if mode == "pr" or (mode == "ci" and ref != default_ref):
        print(f"[defectdojo] {mode} scan of {ref or 'a pull request'} - only the default branch "
              f"({app.default_branch}) and full scans are sent")
        return 0

    key = env("DEFECTDOJO_API_KEY")
    if not key:
        warn(f"secret DEFECTDOJO_API_KEY is not available: define it in the variable group "
             f"'{dd.variable_group}' of this project and let this pipeline use the group (docs/defectdojo.md)")
        return 1

    reports = Path(env("REPORT_DIR") or ".")
    context = {}
    if (reports / "scan-context.json").exists():
        context = json.loads((reports / "scan-context.json").read_text(encoding="utf-8"))
    repo_url = urllib.parse.urlsplit(env("APP_URL"))
    scm_uri = urllib.parse.urlunsplit(repo_url._replace(netloc=repo_url.hostname or "")) if repo_url.scheme else ""
    commit = str(context.get("target_sha") or env("APP_VERSION") or "")
    commit = "" if commit == "unknown" else commit
    links = Links(scm_uri, commit)
    gate_findings: list[dict] = []
    if (reports / "gate-result.json").exists():
        gate_findings = json.loads((reports / "gate-result.json").read_text(encoding="utf-8")).get("findings", [])
    try:
        policy = gate.load_policy(config_dir / "policies" / "security-gates.yaml",
                                  config_dir / "policies" / "repos" / f"{app.name}.yaml",
                                  known_tools=gate.discover_tools(tools_dir))
    except gate.GateConfigError:
        policy = None
    api = Dojo(dd.url, key, dd.verify_tls)

    errors = 0
    product_id = None
    for tool in env("SCAN_TOOLS").split():
        tool_env = gate.read_tool_env(tools_dir / tool / "tool.env")
        status_file, report = reports / f"{tool}.status", reports / f"{tool}.json"
        status = status_file.read_text(encoding="utf-8").strip() if status_file.exists() else "missing"
        if status != "0" or not report.exists():
            warn(f"{tool}: scanner did not complete (status {status}) - its report is not sent")
            continue
        scan_type = tool_env.get("TOOL_DEFECTDOJO_SCAN_TYPE") or DEFAULT_SCAN_TYPES.get(tool_env.get("TOOL_FORMAT", ""))
        if not scan_type:
            warn(f"{tool}: no DefectDojo scan type (set TOOL_DEFECTDOJO_SCAN_TYPE in tools/{tool}/tool.env)")
            continue
        complete = tool_report_complete(tool_env)
        fields = {
            "scan_type": scan_type,
            "product_type_name": dd.product_type,
            "product_name": app.name,
            "engagement_name": app.default_branch,
            "test_title": tool,
            "auto_create_context": "true",
            "deduplication_on_engagement": "true",
            "close_old_findings": "true" if complete else "false",
            "active": "true",
            "verified": "false",
            "minimum_severity": dd.minimum_severity,
            "scan_date": dt.date.today().isoformat(),
            "branch_tag": app.default_branch,
            "tags": f"cisd-security,{target},{mode}",
        }
        for name, value in (("commit_hash", commit),
                            ("build_id", env("BUILD_BUILDID")), ("source_code_management_uri", scm_uri)):
            if value and value != "unknown":
                fields[name] = value
        try:
            result = post_reimport(dd.url, key, fields, report, dd.verify_tls)
        except urllib.error.HTTPError as exc:
            errors += 1
            detail = exc.read().decode(errors="replace")[:300]
            warn(f"{tool}: DefectDojo answered HTTP {exc.code}: {detail}")
            continue
        except (urllib.error.URLError, OSError, ValueError) as exc:
            errors += 1
            warn(f"{tool}: cannot reach DefectDojo at {dd.url}: {getattr(exc, 'reason', exc)}")
            continue
        product_id = result.get("product_id") or product_id
        try:
            updated = enrich(api, result, app, tool, target, mode, links, gate_findings,
                             policy.tools.get(tool) if policy else None)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            errors += 1
            updated = 0
            warn(f"{tool}: imported, but adding the cisd-security context failed: {getattr(exc, 'reason', exc)}")
        print(f"[defectdojo] {app.name}/{app.default_branch}/{tool}: sent ({scan_type}, "
              f"{'complete - closes fixed findings' if complete else 'partial - only adds findings'}), "
              f"test {result.get('test_id') or result.get('test', '?')}, {updated} finding(s) re-tagged")
    if product_id:
        try:
            describe_product(api, int(product_id), app, scm_uri)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            warn(f"product description not updated: {getattr(exc, 'reason', exc)}")
        print(f"[defectdojo] {dd.url}/product/{product_id}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
