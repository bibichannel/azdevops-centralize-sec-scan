#!/usr/bin/env python3
"""Send the raw scanner reports of a security job to SecureOne (central findings platform).

Runs in every security job right after the gate (modules/steps/gate.yml), in the SAME
job as the scan, so an app team cannot change the reports in between. It never changes
the gate decision: on a problem it prints a warning and exits 1, and the pipeline step
is `continueOnError` (the run shows "partially succeeded").

For each scanner of the job it sends one request, the same as this curl command:

    curl --request POST "$URL/api/report/upload-webhook/" \\
      --header "Authorization: Token $SECUREONE_TOKEN" \\
      --form "scanner=semgrep" \\
      --form "file=@semgrep.json;type=application/json" \\
      --form "asset_group=<id>" \\
      --form 'asset_data={"asset_type":"repository","name":"<project>/<repo>","repo_url":"...","branch":"main"}'

What is sent:
  scanner      TOOL_SECUREONE_SCANNER of tools/<tool>/tool.env (empty = not sent)
  file         $REPORT_DIR/<tool>.json, the raw report of the scanner
  asset_group  secureone.asset_group of the registry (one id for every app)
  asset_data   the repository: "<project>/<repo>" from the registry, its URL, the branch

Which reports are sent:
  every run except pull requests (unless secureone.pull_requests is true). A report is
  skipped when its scanner failed (exit code not 0): it may be incomplete.

Configuration comes ONLY from cicd-security (registry `secureone` block in
$CICD_CONFIG_DIR), never from pipeline variables: an app pipeline must not be able to
send the token to another server. The token is the secret variable SECUREONE_TOKEN of
the variable group named in the registry.
"""
from __future__ import annotations

import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_pipelines as gen  # noqa: E402
import security_gate as gate  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ENDPOINT = "/api/report/upload-webhook/"
ATTEMPTS = 3
RETRY_STATUS = {429, 500, 502, 503, 504}


def env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    return "" if value.startswith("$(") else value          # undefined pipeline macro


def in_azure() -> bool:
    return env("TF_BUILD").lower() == "true"


def warn(msg: str) -> None:
    if in_azure():
        print(f"##vso[task.logissue type=warning][secureone] {msg}")
    else:
        print(f"WARNING: {msg}", file=sys.stderr)


def info(msg: str) -> None:
    print(f"[secureone] {msg}")


def branch_name(ref: str) -> str:
    return ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref


def public_url(url: str) -> str:
    """Repository URL without the user name Azure puts in it (https://org@dev.azure.com/...)."""
    parts = urllib.parse.urlsplit(url)
    if not parts.scheme or not parts.hostname:
        return url
    host = parts.hostname + (f":{parts.port}" if parts.port else "")
    return urllib.parse.urlunsplit((parts.scheme, host, parts.path, "", ""))


def multipart(fields: dict[str, str], file_name: str, content: bytes) -> tuple[bytes, str]:
    boundary = f"----cicd{uuid.uuid4().hex}"
    out = bytearray()
    for key, value in fields.items():
        out += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n".encode()
        out += value.encode() + b"\r\n"
    out += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{file_name}\"\r\n"
            "Content-Type: application/json\r\n\r\n").encode()
    out += content + f"\r\n--{boundary}--\r\n".encode()
    return bytes(out), f"multipart/form-data; boundary={boundary}"


def upload(url: str, token: str, fields: dict[str, str], report: Path, verify_tls: bool) -> tuple[int, str]:
    """POST one report. Returns (HTTP status, response text); status 0 = no answer."""
    body, ctype = multipart(fields, report.name, report.read_bytes())
    context = None if verify_tls else ssl._create_unverified_context()  # noqa: S323 - opt-in for test servers
    status, text = 0, ""
    for attempt in range(1, ATTEMPTS + 1):
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Authorization": f"Token {token}", "Content-Type": ctype, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=120, context=context) as resp:
                return resp.status, resp.read().decode(errors="replace")
        except urllib.error.HTTPError as exc:
            status, text = exc.code, exc.read().decode(errors="replace")
            if status not in RETRY_STATUS:
                return status, text
        except (urllib.error.URLError, OSError) as exc:
            status, text = 0, str(getattr(exc, "reason", exc))
        if attempt < ATTEMPTS:
            time.sleep(5 * attempt)
    return status, text


def main(argv: list[str] | None = None) -> int:
    del argv
    config_dir = Path(env("CICD_CONFIG_DIR") or ROOT)
    tools_dir = ROOT / "tools"
    try:
        registry = gen.load_registry(config_dir / "apps" / "registry.yaml", gate.discover_tools(tools_dir))
    except (gen.RegistryError, gate.GateConfigError) as exc:
        warn(f"cannot read the registry: {exc}")
        return 1
    so = registry.secureone
    if not so.enabled:
        info("secureone.enabled is false in apps/registry.yaml - nothing to send")
        return 0
    app = registry.app(env("APP_NAME"))
    if app is None:
        warn(f"application {env('APP_NAME')!r} is not in the registry")
        return 1

    mode = env("SCAN_MODE")
    if mode == "pr" and not so.pull_requests:
        info("pull request scan - not sent (set secureone.pull_requests: true to send it)")
        return 0
    token = env("SECUREONE_TOKEN")
    if not token:
        warn(f"SECUREONE_TOKEN is empty - add it as a secret variable to the variable group "
             f"'{so.variable_group}' and allow this pipeline to use the group (docs/secureone.md)")
        return 1

    branch = branch_name(env("PR_SOURCE_BRANCH") if mode == "pr" else env("APP_REF"))
    asset_data = {
        "asset_type": "repository",
        "name": app.repo_path,
        "repo_url": public_url(env("APP_URL")),
        "branch": branch,
    }
    asset_group = so.asset_group
    url = so.url + ENDPOINT
    report_dir = Path(env("REPORT_DIR") or ".")
    info(f"app={app.name} branch={branch or '?'} mode={mode or '?'} asset_group={asset_group} -> {url}")

    results, failed = [], 0
    for tool in env("SCAN_TOOLS").split():
        tool_env = tools_dir / tool / "tool.env"
        scanner = gate.read_tool_env(tool_env).get("TOOL_SECUREONE_SCANNER", "") if tool_env.exists() else ""
        entry = {"tool": tool, "scanner": scanner}
        report = report_dir / f"{tool}.json"
        status_file = report_dir / f"{tool}.status"
        exit_code = status_file.read_text(encoding="utf-8").strip() if status_file.exists() else ""
        if not scanner:
            entry["result"] = "skipped: no TOOL_SECUREONE_SCANNER"
            info(f"{tool}: not sent (TOOL_SECUREONE_SCANNER is empty)")
        elif exit_code != "0" or not report.is_file():
            entry["result"] = "skipped: scanner failed"
            warn(f"{tool}: not sent, the scanner did not finish (exit code {exit_code or '?'})")
        else:
            fields = {"scanner": scanner, "asset_group": asset_group, "asset_data": json.dumps(asset_data)}
            status, text = upload(url, token, fields, report, so.verify_tls)
            entry["http_status"] = status
            if 200 <= status < 300:
                entry["result"] = "sent"
                info(f"{tool}: sent as scanner '{scanner}' (HTTP {status})")
            else:
                failed += 1
                entry["result"] = "failed"
                detail = f"HTTP {status}" if status else "no answer"
                warn(f"{tool}: SecureOne refused the report ({detail}): {text.strip()[:500]}")
        results.append(entry)

    if report_dir.is_dir():
        (report_dir / "secureone-upload.json").write_text(json.dumps({
            "url": url, "asset_group": asset_group, "asset_data": asset_data, "reports": results,
        }, indent=2), encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
