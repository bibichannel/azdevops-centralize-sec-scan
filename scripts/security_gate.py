#!/usr/bin/env python3
"""Central security gate for the sec-01 security pipeline.

Reads the raw JSON reports produced by Gitleaks, Semgrep and Trivy, normalises
every finding to one severity scale, applies time-boxed exceptions from
``policies/exceptions.yaml`` and decides pass/fail according to
``policies/security-gates.yaml``.

Design rules:
  * Fail closed: a missing/unparsable report or a scanner that exited with an
    error fails the gate, even in audit mode. "We could not scan" must never
    look like "we found nothing".
  * Thresholds and exceptions live only in sec-01 (owned by the security team),
    never in the application repository.

Exit codes:
  0  gate passed (or audit mode with findings)
  1  gate failed: blocking findings
  2  gate error: invalid policy/exceptions, missing report or scanner error
"""
from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import fnmatch
import json
import os
import sys
from pathlib import Path
from typing import Any

import yaml

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
KNOWN_TOOLS = ("gitleaks", "semgrep", "trivy")
ENFORCEMENT_VALUES = ("enforce", "audit")
MODES = ("pr", "ci", "full")

# Semgrep Community rules use ERROR/WARNING/INFO; newer rules may already use
# CRITICAL/HIGH/MEDIUM/LOW. Everything is mapped onto one scale.
SEMGREP_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "ERROR": "HIGH",
    "HIGH": "HIGH",
    "WARNING": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "INFO": "LOW",
    "LOW": "LOW",
    "INVENTORY": "INFO",
    "EXPERIMENT": "INFO",
}

EXIT_PASS, EXIT_BLOCKED, EXIT_ERROR = 0, 1, 2


class GateConfigError(Exception):
    """Policy or exceptions file is invalid."""


class ReportError(Exception):
    """A scanner report is missing or cannot be parsed."""


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclasses.dataclass
class Finding:
    tool: str
    rule_id: str
    severity: str  # normalised, one of SEVERITIES
    native_severity: str
    title: str
    path: str = ""
    line: int | None = None
    fingerprints: tuple[str, ...] = ()
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    url: str | None = None
    commit: str | None = None
    status: str = "info"  # blocking | warning | info | suppressed
    exception_ref: str | None = None

    @property
    def location(self) -> str:
        if self.path and self.line:
            return f"{self.path}:{self.line}"
        return self.path or "-"

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ToolPolicy:
    enabled: bool
    fail_on: frozenset[str]
    warn_on: frozenset[str]
    unfixed_is_warning: bool = False  # trivy only


@dataclasses.dataclass
class Policy:
    enforcement: dict[str, str]
    tools: dict[str, ToolPolicy]
    max_exception_days: int
    require_fingerprint_for: frozenset[str]
    max_annotations: int


@dataclasses.dataclass
class ExceptionRule:
    index: int
    tool: str
    reason: str
    approved_by: str
    expires: dt.date
    rule_id: str | None = None
    fingerprint: str | None = None
    path: str | None = None
    package: str | None = None
    repos: tuple[str, ...] = ()
    ticket: str | None = None

    @property
    def ref(self) -> str:
        label = self.ticket or self.rule_id or self.fingerprint or "exception"
        return f"#{self.index} {label} (expires {self.expires.isoformat()})"

    def matches(self, f: Finding, repo_name: str) -> bool:
        if f.tool != self.tool:
            return False
        if self.rule_id and self.rule_id.lower() != f.rule_id.lower():
            return False
        if self.fingerprint and self.fingerprint not in f.fingerprints:
            return False
        if self.path and not fnmatch.fnmatch(f.path, self.path):
            return False
        if self.package and (f.package or "").lower() != self.package.lower():
            return False
        if self.repos and _repo_basename(repo_name) not in {_repo_basename(r) for r in self.repos}:
            return False
        return True


def _repo_basename(name: str) -> str:
    return name.strip().rstrip("/").split("/")[-1].lower()


# --------------------------------------------------------------------------- #
# Policy / exceptions loading
# --------------------------------------------------------------------------- #
def _load_yaml(path: Path) -> Any:
    try:
        with path.open(encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except FileNotFoundError as exc:
        raise GateConfigError(f"{path} not found") from exc
    except yaml.YAMLError as exc:
        raise GateConfigError(f"{path} is not valid YAML: {exc}") from exc


def _severity_set(value: Any, where: str) -> frozenset[str]:
    if value is None:
        return frozenset()
    if not isinstance(value, list):
        raise GateConfigError(f"{where} must be a list of severities")
    out = set()
    for item in value:
        sev = str(item).upper()
        if sev not in SEVERITIES:
            raise GateConfigError(f"{where}: unknown severity '{item}' (allowed: {', '.join(SEVERITIES)})")
        out.add(sev)
    return frozenset(out)


def load_policy(path: Path) -> Policy:
    raw = _load_yaml(path) or {}
    if not isinstance(raw, dict):
        raise GateConfigError(f"{path}: top level must be a mapping")
    if raw.get("version") != 1:
        raise GateConfigError(f"{path}: unsupported policy version {raw.get('version')!r} (expected 1)")

    enforcement_raw = raw.get("enforcement") or {}
    enforcement = {}
    for mode in MODES:
        value = str(enforcement_raw.get(mode, "enforce")).lower()
        if value not in ENFORCEMENT_VALUES:
            raise GateConfigError(f"enforcement.{mode} must be one of {ENFORCEMENT_VALUES}, got {value!r}")
        enforcement[mode] = value

    tools_raw = raw.get("tools") or {}
    unknown = set(tools_raw) - set(KNOWN_TOOLS)
    if unknown:
        raise GateConfigError(f"tools: unknown tool(s) {sorted(unknown)}")
    tools = {}
    for tool in KNOWN_TOOLS:
        cfg = tools_raw.get(tool) or {}
        fail_on = _severity_set(cfg.get("fail_on", ["CRITICAL"]), f"tools.{tool}.fail_on")
        warn_on = _severity_set(cfg.get("warn_on", []), f"tools.{tool}.warn_on")
        overlap = fail_on & warn_on
        if overlap:
            raise GateConfigError(f"tools.{tool}: {sorted(overlap)} listed in both fail_on and warn_on")
        tools[tool] = ToolPolicy(
            enabled=bool(cfg.get("enabled", True)),
            fail_on=fail_on,
            warn_on=warn_on,
            unfixed_is_warning=bool(cfg.get("unfixed_is_warning", False)),
        )

    exc_cfg = raw.get("exceptions") or {}
    max_days = int(exc_cfg.get("max_validity_days", 90))
    if max_days <= 0:
        raise GateConfigError("exceptions.max_validity_days must be > 0")
    require_fp = frozenset(str(t) for t in exc_cfg.get("require_fingerprint_for", ["gitleaks"]))

    return Policy(
        enforcement=enforcement,
        tools=tools,
        max_exception_days=max_days,
        require_fingerprint_for=require_fp,
        max_annotations=int(raw.get("max_annotations", 50)),
    )


def _parse_date(value: Any, where: str) -> dt.date:
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError as exc:
        raise GateConfigError(f"{where}: expires must be YYYY-MM-DD, got {value!r}") from exc


def load_exceptions(path: Path, policy: Policy, today: dt.date) -> tuple[list[ExceptionRule], list[ExceptionRule]]:
    """Return (active, expired). Invalid entries raise GateConfigError."""
    if not path.exists():
        return [], []
    raw = _load_yaml(path) or {}
    entries = raw.get("exceptions") or []
    if not isinstance(entries, list):
        raise GateConfigError(f"{path}: 'exceptions' must be a list")

    active, expired, errors = [], [], []
    latest_allowed = today + dt.timedelta(days=policy.max_exception_days)
    for i, entry in enumerate(entries, start=1):
        where = f"{path.name} entry #{i}"
        if not isinstance(entry, dict):
            errors.append(f"{where}: must be a mapping")
            continue
        tool = str(entry.get("tool", "")).lower()
        if tool not in KNOWN_TOOLS:
            errors.append(f"{where}: tool must be one of {KNOWN_TOOLS}")
            continue
        missing = [k for k in ("reason", "approved_by", "expires") if not entry.get(k)]
        if missing:
            errors.append(f"{where}: missing required field(s) {missing}")
            continue
        rule_id = entry.get("id")
        fingerprint = entry.get("fingerprint")
        if not rule_id and not fingerprint:
            errors.append(f"{where}: needs 'id' or 'fingerprint'")
            continue
        if tool in policy.require_fingerprint_for and not fingerprint:
            errors.append(f"{where}: {tool} exceptions must use 'fingerprint' (a rule-wide exception would hide every secret of that type)")
            continue
        try:
            expires = _parse_date(entry["expires"], where)
        except GateConfigError as exc:
            errors.append(str(exc))
            continue
        if expires > latest_allowed:
            errors.append(
                f"{where}: expires {expires} is more than {policy.max_exception_days} days ahead "
                f"(latest allowed {latest_allowed}); exceptions must be time-boxed"
            )
            continue
        repos = entry.get("repos") or []
        if isinstance(repos, str):
            repos = [repos]
        rule = ExceptionRule(
            index=i,
            tool=tool,
            reason=str(entry["reason"]),
            approved_by=str(entry["approved_by"]),
            expires=expires,
            rule_id=str(rule_id) if rule_id else None,
            fingerprint=str(fingerprint) if fingerprint else None,
            path=str(entry["path"]) if entry.get("path") else None,
            package=str(entry["package"]) if entry.get("package") else None,
            repos=tuple(str(r) for r in repos),
            ticket=str(entry["ticket"]) if entry.get("ticket") else None,
        )
        (expired if expires < today else active).append(rule)

    if errors:
        raise GateConfigError("invalid exceptions:\n  - " + "\n  - ".join(errors))
    return active, expired


# --------------------------------------------------------------------------- #
# Report parsers
# --------------------------------------------------------------------------- #
def _read_json(path: Path) -> Any:
    if not path.exists():
        raise ReportError(f"report not found: {path.name}")
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ReportError(f"{path.name} is not valid JSON: {exc}") from exc


def _clean_path(p: str | None) -> str:
    p = (p or "").replace("\\", "/")
    for prefix in ("./", "/src/"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    return p


def parse_gitleaks(data: Any) -> tuple[list[Finding], list[str]]:
    if data is None:
        return [], []
    if not isinstance(data, list):
        raise ReportError("gitleaks.json: expected a JSON array")
    findings = []
    for item in data:
        rule = str(item.get("RuleID") or "unknown-secret")
        path = _clean_path(item.get("File"))
        line = item.get("StartLine")
        fps = []
        if item.get("Fingerprint"):
            fps.append(str(item["Fingerprint"]))
        # Commit-independent fingerprint: survives squash merges / rebases.
        fps.append(f"{path}:{rule}:{line}")
        findings.append(
            Finding(
                tool="gitleaks",
                rule_id=rule,
                severity="CRITICAL",  # every verified-looking secret is critical
                native_severity="SECRET",
                title=str(item.get("Description") or rule),
                path=path,
                line=line if isinstance(line, int) else None,
                fingerprints=tuple(fps),
                commit=item.get("Commit") or None,
            )
        )
    return findings, []


def parse_semgrep(data: Any) -> tuple[list[Finding], list[str]]:
    if data is None:
        raise ReportError("semgrep.json is empty")
    if not isinstance(data, dict) or "results" not in data:
        raise ReportError("semgrep.json: expected an object with 'results'")
    findings = []
    for r in data.get("results") or []:
        extra = r.get("extra") or {}
        native = str(extra.get("severity") or "UNKNOWN").upper()
        rule = str(r.get("check_id") or "unknown-rule")
        path = _clean_path(r.get("path"))
        line = (r.get("start") or {}).get("line")
        message = " ".join(str(extra.get("message") or rule).split())
        meta = extra.get("metadata") or {}
        url = meta.get("source") or (meta.get("references") or [None])[0]
        findings.append(
            Finding(
                tool="semgrep",
                rule_id=rule,
                severity=SEMGREP_SEVERITY_MAP.get(native, "UNKNOWN"),
                native_severity=native,
                title=message[:300],
                path=path,
                line=line if isinstance(line, int) else None,
                fingerprints=(f"{rule}:{path}:{line}",),
                url=url if isinstance(url, str) else None,
            )
        )
    notes = []
    for err in data.get("errors") or []:
        level = str(err.get("level") or "error")
        msg = " ".join(str(err.get("message") or err.get("type") or "semgrep error").split())
        notes.append(f"semgrep {level}: {msg[:300]}")
    return findings, notes


def parse_trivy(data: Any) -> tuple[list[Finding], list[str]]:
    if data is None:
        raise ReportError("trivy.json is empty")
    if not isinstance(data, dict):
        raise ReportError("trivy.json: expected a JSON object")
    findings = []
    for result in data.get("Results") or []:
        target = _clean_path(result.get("Target"))
        for v in result.get("Vulnerabilities") or []:
            vid = str(v.get("VulnerabilityID") or "UNKNOWN-VULN")
            sev = str(v.get("Severity") or "UNKNOWN").upper()
            if sev not in SEVERITIES:
                sev = "UNKNOWN"
            pkg = v.get("PkgName")
            installed = v.get("InstalledVersion")
            findings.append(
                Finding(
                    tool="trivy",
                    rule_id=vid,
                    severity=sev,
                    native_severity=sev,
                    title=str(v.get("Title") or vid)[:300],
                    path=target,
                    fingerprints=(f"{vid}:{pkg}:{installed}:{target}",),
                    package=pkg,
                    installed_version=installed,
                    fixed_version=v.get("FixedVersion") or None,
                    url=v.get("PrimaryURL"),
                )
            )
    return findings, []


PARSERS = {"gitleaks": parse_gitleaks, "semgrep": parse_semgrep, "trivy": parse_trivy}


# --------------------------------------------------------------------------- #
# Gate evaluation
# --------------------------------------------------------------------------- #
@dataclasses.dataclass
class GateResult:
    decision: str  # PASSED | FAILED | PASSED_AUDIT | ERROR
    exit_code: int
    mode: str
    enforcement: str
    context: dict[str, Any]
    findings: list[Finding]
    tool_errors: list[str]
    notes: list[str]
    expired_exceptions: list[ExceptionRule]
    tools_run: list[str]


def classify(f: Finding, tp: ToolPolicy) -> str:
    if f.severity in tp.fail_on:
        if f.tool == "trivy" and tp.unfixed_is_warning and not f.fixed_version:
            return "warning"
        return "blocking"
    if f.severity in tp.warn_on:
        return "warning"
    return "info"


def evaluate(
    reports_dir: Path,
    policy: Policy,
    active_exceptions: list[ExceptionRule],
    expired_exceptions: list[ExceptionRule],
    mode: str,
    repo_name: str,
    context: dict[str, Any],
) -> GateResult:
    findings: list[Finding] = []
    tool_errors: list[str] = []
    notes: list[str] = []
    tools_run: list[str] = []

    for tool in KNOWN_TOOLS:
        tp = policy.tools[tool]
        if not tp.enabled:
            notes.append(f"{tool} is disabled in security-gates.yaml")
            continue
        tools_run.append(tool)

        status_file = reports_dir / f"{tool}.status"
        if not status_file.exists():
            tool_errors.append(f"{tool}: scanner did not run (no {status_file.name})")
            continue
        status = status_file.read_text(encoding="utf-8").strip()
        if status != "0":
            tool_errors.append(f"{tool}: scanner exited with code {status or '?'} - see the '{tool}' step log")
            continue
        try:
            tool_findings, tool_notes = PARSERS[tool](_read_json(reports_dir / f"{tool}.json"))
        except ReportError as exc:
            tool_errors.append(f"{tool}: {exc}")
            continue
        notes.extend(tool_notes)

        for f in tool_findings:
            exc = next((e for e in active_exceptions if e.matches(f, repo_name)), None)
            if exc:
                f.status, f.exception_ref = "suppressed", exc.ref
            else:
                f.status = classify(f, tp)
            findings.append(f)

    enforcement = policy.enforcement.get(mode, "enforce")
    blocking = [f for f in findings if f.status == "blocking"]
    if tool_errors:
        decision, code = "ERROR", EXIT_ERROR
    elif blocking and enforcement == "enforce":
        decision, code = "FAILED", EXIT_BLOCKED
    elif blocking:
        decision, code = "PASSED_AUDIT", EXIT_PASS
    else:
        decision, code = "PASSED", EXIT_PASS

    return GateResult(
        decision=decision,
        exit_code=code,
        mode=mode,
        enforcement=enforcement,
        context=context,
        findings=findings,
        tool_errors=tool_errors,
        notes=notes,
        expired_exceptions=expired_exceptions,
        tools_run=tools_run,
    )


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
STATUS_RANK = {"blocking": 0, "warning": 1, "info": 2, "suppressed": 3}
DECISION_LABEL = {
    "PASSED": "PASSED",
    "FAILED": "FAILED - merge is blocked",
    "PASSED_AUDIT": "PASSED (audit mode - blocking findings were NOT enforced)",
    "ERROR": "ERROR - scan incomplete, failing closed",
}


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (STATUS_RANK[f.status], SEV_RANK[f.severity], f.tool, f.path, f.line or 0))


def _md(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def _details(f: Finding) -> str:
    if f.tool == "trivy":
        fix = f.fixed_version or "no fix yet"
        return f"{f.package} {f.installed_version} -> {fix}: {f.title}"
    if f.tool == "gitleaks" and f.commit:
        return f"{f.title} (commit {f.commit[:10]})"
    return f.title


def counts_by_tool(result: GateResult) -> dict[str, dict[str, int]]:
    table = {t: {"blocking": 0, "warning": 0, "info": 0, "suppressed": 0} for t in result.tools_run}
    for f in result.findings:
        table[f.tool][f.status] += 1
    return table


def render_markdown(result: GateResult, max_rows: int) -> str:
    ctx = result.context
    lines = [
        f"## Security gate: {DECISION_LABEL[result.decision]}",
        "",
        "| | |",
        "|---|---|",
        f"| Repository | {_md(ctx.get('repo_name', '-'))} |",
        f"| Mode | {result.mode} ({result.enforcement}) |",
        f"| Scanned | {_md(ctx.get('description', '-'))} |",
        f"| Commit | {_md(ctx.get('target_sha', '-'))} |",
        f"| Secret scan scope | {_md(ctx.get('gitleaks_scope', '-'))} |",
        f"| SAST scope | {_md(ctx.get('semgrep_scope', '-'))} |",
        "",
    ]
    if result.tool_errors:
        lines += ["### Scanner errors (gate fails closed)", ""]
        lines += [f"- {_md(e)}" for e in result.tool_errors]
        lines.append("")

    lines += ["### Results by tool", "", "| Tool | Blocking | Warning | Info | Suppressed |", "|---|---:|---:|---:|---:|"]
    for tool, c in counts_by_tool(result).items():
        lines.append(f"| {tool} | {c['blocking']} | {c['warning']} | {c['info']} | {c['suppressed']} |")
    lines.append("")

    for status, heading in (("blocking", "Blocking findings"), ("warning", "Warnings"), ("suppressed", "Suppressed by approved exception")):
        rows = [f for f in _sorted(result.findings) if f.status == status]
        if not rows:
            continue
        lines += [f"### {heading} ({len(rows)})", ""]
        extra_col = " Exception |" if status == "suppressed" else ""
        lines += [
            f"| Tool | Severity | Rule / ID | Location | Details |{extra_col}",
            "|---|---|---|---|---|" + ("---|" if extra_col else ""),
        ]
        for f in rows[:max_rows]:
            sev = f.severity if f.native_severity == f.severity else f"{f.severity} ({f.native_severity})"
            row = f"| {f.tool} | {sev} | {_md(f.rule_id)} | {_md(f.location)} | {_md(_details(f))} |"
            if extra_col:
                row += f" {_md(f.exception_ref)} |"
            lines.append(row)
        if len(rows) > max_rows:
            lines.append(f"\n_...and {len(rows) - max_rows} more - see the security-reports artifact._")
        lines.append("")

    neutralized = ctx.get("neutralized_files") or []
    if neutralized:
        lines += [
            "### Repository-level suppression files were ignored",
            "",
            "Suppressions must be requested as exceptions in sec-01 (`policies/exceptions.yaml`).",
            "",
        ]
        lines += [f"- `{_md(p)}`" for p in neutralized]
        lines.append("")

    if result.expired_exceptions:
        lines += ["### Expired exceptions (no longer applied)", ""]
        lines += [f"- {_md(e.ref)} - {_md(e.reason)}" for e in result.expired_exceptions]
        lines.append("")

    if result.notes:
        lines += ["### Notes", ""]
        lines += [f"- {_md(n)}" for n in result.notes[:max_rows]]
        lines.append("")

    lines += [
        "---",
        "Fix the blocking findings and push again. If a finding is a false positive or an accepted risk, "
        "request a time-boxed exception from the security team (sec-01 `policies/exceptions.yaml`).",
    ]
    return "\n".join(lines) + "\n"


def _vso_escape_prop(value: str) -> str:
    return value.replace("%", "%AZP25").replace(";", "%3B").replace("]", "%5D").replace("\r", "%0D").replace("\n", "%0A")


def _vso_escape_msg(value: str) -> str:
    return value.replace("%", "%AZP25").replace("\r", "%0D").replace("\n", "%0A")


def emit_azure_annotations(result: GateResult, max_annotations: int, out=None) -> None:
    out = out or sys.stdout
    emitted = 0
    for err in result.tool_errors:
        print(f"##vso[task.logissue type=error]{_vso_escape_msg('[security-gate] ' + err)}", file=out)
    for f in _sorted(result.findings):
        if f.status not in ("blocking", "warning") or emitted >= max_annotations:
            continue
        kind = "error" if f.status == "blocking" else "warning"
        props = f"type={kind}"
        if f.path:
            props += f";sourcepath={_vso_escape_prop(f.path)}"
        if f.line:
            props += f";linenumber={f.line}"
        msg = f"[{f.tool}] {f.severity} {f.rule_id} at {f.location}: {_details(f)}"
        print(f"##vso[task.logissue {props}]{_vso_escape_msg(msg)}", file=out)
        emitted += 1


def render_console(result: GateResult) -> str:
    out = [f"Security gate: {DECISION_LABEL[result.decision]}  [mode={result.mode}, {result.enforcement}]"]
    for tool, c in counts_by_tool(result).items():
        out.append(f"  {tool:<9} blocking={c['blocking']:<4} warning={c['warning']:<4} info={c['info']:<4} suppressed={c['suppressed']}")
    for e in result.tool_errors:
        out.append(f"  ERROR: {e}")
    for f in _sorted(result.findings):
        if f.status == "blocking":
            out.append(f"  BLOCK [{f.tool}] {f.severity:<8} {f.rule_id} @ {f.location} - {_details(f)}")
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--policy", required=True, type=Path)
    ap.add_argument("--exceptions", required=True, type=Path)
    ap.add_argument("--reports-dir", type=Path)
    ap.add_argument("--mode", choices=MODES)
    ap.add_argument("--repo-name", default="")
    ap.add_argument("--today", help="override today's date (YYYY-MM-DD), for tests")
    ap.add_argument("--validate-only", action="store_true", help="only validate policy and exceptions files")
    args = ap.parse_args(argv)

    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
    in_azure = os.environ.get("TF_BUILD", "").lower() == "true"

    try:
        policy = load_policy(args.policy)
        active, expired = load_exceptions(args.exceptions, policy, today)
    except GateConfigError as exc:
        print(f"Security gate configuration error: {exc}", file=sys.stderr)
        if in_azure:
            print(f"##vso[task.logissue type=error]{_vso_escape_msg('[security-gate] ' + str(exc))}")
        return EXIT_ERROR

    if args.validate_only:
        print(f"Policy OK. Exceptions: {len(active)} active, {len(expired)} expired.")
        for e in expired:
            print(f"  expired: {e.ref} - {e.reason}")
        return EXIT_PASS

    if not args.reports_dir or not args.mode:
        ap.error("--reports-dir and --mode are required unless --validate-only is used")

    context: dict[str, Any] = {}
    ctx_file = args.reports_dir / "scan-context.json"
    if ctx_file.exists():
        try:
            context = json.loads(ctx_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            context = {}
    repo_name = args.repo_name or context.get("repo_name", "")
    context.setdefault("repo_name", repo_name)

    result = evaluate(args.reports_dir, policy, active, expired, args.mode, repo_name, context)

    summary_md = args.reports_dir / "security-summary.md"
    summary_md.write_text(render_markdown(result, policy.max_annotations), encoding="utf-8")
    (args.reports_dir / "gate-result.json").write_text(
        json.dumps(
            {
                "decision": result.decision,
                "mode": result.mode,
                "enforcement": result.enforcement,
                "context": context,
                "counts": counts_by_tool(result),
                "tool_errors": result.tool_errors,
                "findings": [f.to_dict() for f in _sorted(result.findings)],
            },
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )

    print(render_console(result))
    if in_azure:
        emit_azure_annotations(result, policy.max_annotations)
        print(f"##vso[task.uploadsummary]{summary_md.resolve()}")
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
