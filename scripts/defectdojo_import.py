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
        for name, value in (("commit_hash", context.get("target_sha") or env("APP_VERSION")),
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
        print(f"[defectdojo] {app.name}/{app.default_branch}/{tool}: sent ({scan_type}, "
              f"{'complete - closes fixed findings' if complete else 'partial - only adds findings'}), "
              f"test {result.get('test_id') or result.get('test', '?')}")
    if product_id:
        print(f"[defectdojo] {dd.url}/product/{product_id}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
