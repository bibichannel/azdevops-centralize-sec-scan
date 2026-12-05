#!/usr/bin/env python3
"""Central security gate of the cisd-security modules.

Reads the reports written by the scanner plugins (tools/<name>/), normalises
every finding to one severity scale, applies time-boxed exceptions and decides
pass/fail according to the policy.

  policies/security-gates.yaml        global thresholds (required)
  policies/repos/<app>.yaml           optional per-app override
  policies/exceptions.yaml            global exceptions (can filter with `repos:`)
  policies/exceptions/<app>.yaml      optional per-app exceptions (scoped to that app)
  policies/switches.yaml              kill switches: temporarily downgrade (audit) or
                                      turn off a tool / rule, max 30 days, approved

Report formats (TOOL_FORMAT in tools/<name>/tool.env):
  gitleaks | semgrep | trivy   dedicated parsers (richer details)
  sarif                        any SARIF 2.1.0 tool - new plugins need no code here

Design rules:
  * Fail closed: a missing/unparsable report, a scanner that exited with an
    error, or a tool without a policy entry fails the gate (even in audit mode).
  * Thresholds, exceptions and switches live only in cisd-security, never in
    application repos.

Exit codes:
  0  gate passed (or audit mode with findings)
  1  gate failed: blocking findings
  2  gate error: invalid configuration, missing report or scanner error
"""
from __future__ import annotations

import argparse
import copy
import dataclasses
import datetime as dt
import fnmatch
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Iterable

import yaml

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
ENFORCEMENT_VALUES = ("enforce", "audit")
MODES = ("pr", "ci", "full")
TARGETS = ("source", "image")
SWITCH_ACTIONS = ("audit", "off")
MAX_SWITCH_DAYS = 30
FORMATS = ("gitleaks", "semgrep", "trivy", "sarif")
TOOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")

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
SARIF_LEVEL_MAP = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "INFO"}

EXIT_PASS, EXIT_BLOCKED, EXIT_ERROR = 0, 1, 2


class GateConfigError(Exception):
    """Policy, exceptions or tool configuration is invalid."""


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
    unfixed_is_warning: bool = False  # only meaningful for findings with fix info (trivy)


@dataclasses.dataclass
class Policy:
    enforcement: dict[str, str]
    tools: dict[str, ToolPolicy]
    max_exception_days: int
    require_fingerprint_for: frozenset[str]
    max_annotations: int
    override_file: str | None = None


@dataclasses.dataclass
class ExceptionRule:
    index: int
    source: str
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
        return f"{self.source}#{self.index} {label} (expires {self.expires.isoformat()})"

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


@dataclasses.dataclass
class Switch:
    """Kill switch (policies/switches.yaml).

    action audit: matching blocking findings are reported as warnings
                  (scope without tool = the whole app runs in audit mode)
    action off  : with `rule` the rule's findings are ignored; without `rule`
                  the tool is not run at all (scripts/resolve_app.py drops it)
    Scanner errors still fail the gate: a switch never disables fail-closed.
    """
    index: int
    action: str
    reason: str
    approved_by: str
    expires: dt.date
    app: str | None = None
    tool: str | None = None
    rule: str | None = None
    ticket: str | None = None

    @property
    def ref(self) -> str:
        scope = "/".join(x for x in (self.app or "*", self.tool or "*", self.rule) if x)
        return f"switches.yaml#{self.index} {self.action} {scope} (expires {self.expires.isoformat()})"

    def applies_to_app(self, app: str) -> bool:
        return self.app is None or _repo_basename(self.app) == _repo_basename(app)

    def turns_off_tool(self, tool: str) -> bool:
        return self.action == "off" and self.tool == tool and not self.rule

    def matches(self, f: "Finding") -> bool:
        if self.tool and self.tool != f.tool:
            return False
        if self.rule and self.rule.lower() != f.rule_id.lower():
            return False
        return True


def _repo_basename(name: str) -> str:
    return name.strip().rstrip("/").split("/")[-1].lower()


# --------------------------------------------------------------------------- #
# Tool plugins
# --------------------------------------------------------------------------- #
def read_tool_env(path: Path) -> dict[str, str]:
    """Parse a tools/<name>/tool.env file (KEY=VALUE lines, optional quotes)."""
    out: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        out[key.strip()] = value
    return out


def discover_tools(tools_dir: Path) -> dict[str, str]:
    """Return {tool_name: report_format} for every plugin in tools/."""
    if not tools_dir.is_dir():
        raise GateConfigError(f"tools directory not found: {tools_dir}")
    tools = {}
    for d in sorted(tools_dir.iterdir()):
        if not d.is_dir() or d.name.startswith(("_", ".")):
            continue
        env_file = d / "tool.env"
        if not env_file.exists() or not (d / "run.sh").exists():
            raise GateConfigError(f"tools/{d.name}: run.sh and tool.env are required")
        if not TOOL_NAME_RE.match(d.name):
            raise GateConfigError(f"tools/{d.name}: tool names must match {TOOL_NAME_RE.pattern}")
        env = read_tool_env(env_file)
        fmt = env.get("TOOL_FORMAT", "")
        if fmt not in FORMATS:
            raise GateConfigError(f"tools/{d.name}/tool.env: TOOL_FORMAT must be one of {FORMATS}, got {fmt!r}")
        if not env.get("TOOL_IMAGE"):
            raise GateConfigError(f"tools/{d.name}/tool.env: TOOL_IMAGE is required")
        if env["TOOL_IMAGE"].endswith(":latest") or ":" not in env["TOOL_IMAGE"].rsplit("/", 1)[-1]:
            raise GateConfigError(f"tools/{d.name}/tool.env: TOOL_IMAGE must be pinned to a version or digest, not latest")
        tools[d.name] = fmt
    return tools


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


def _merge_override(base: dict, override: dict, where: str) -> dict:
    """Apply a per-app override. Only enforcement, tools.* and max_annotations
    can be overridden; exception rules stay global."""
    allowed = {"version", "enforcement", "tools", "max_annotations"}
    extra = set(override) - allowed
    if extra:
        raise GateConfigError(f"{where}: only {sorted(allowed - {'version'})} can be overridden, not {sorted(extra)}")
    if override.get("version") != 1:
        raise GateConfigError(f"{where}: unsupported policy version {override.get('version')!r} (expected 1)")
    merged = copy.deepcopy(base)
    if "enforcement" in override:
        merged.setdefault("enforcement", {}).update(override["enforcement"] or {})
    for tool, cfg in (override.get("tools") or {}).items():
        merged.setdefault("tools", {}).setdefault(tool, {})
        merged["tools"][tool] = {**(merged["tools"][tool] or {}), **(cfg or {})}
    if "max_annotations" in override:
        merged["max_annotations"] = override["max_annotations"]
    return merged


def load_policy(path: Path, override_path: Path | None = None, known_tools: Iterable[str] | None = None) -> Policy:
    raw = _load_yaml(path) or {}
    if not isinstance(raw, dict):
        raise GateConfigError(f"{path}: top level must be a mapping")
    if raw.get("version") != 1:
        raise GateConfigError(f"{path}: unsupported policy version {raw.get('version')!r} (expected 1)")

    override_file = None
    if override_path and override_path.exists():
        override = _load_yaml(override_path) or {}
        if not isinstance(override, dict):
            raise GateConfigError(f"{override_path}: top level must be a mapping")
        raw = _merge_override(raw, override, str(override_path))
        override_file = override_path.name

    enforcement_raw = raw.get("enforcement") or {}
    enforcement = {}
    for mode in MODES:
        value = str(enforcement_raw.get(mode, "enforce")).lower()
        if value not in ENFORCEMENT_VALUES:
            raise GateConfigError(f"enforcement.{mode} must be one of {ENFORCEMENT_VALUES}, got {value!r}")
        enforcement[mode] = value

    tools_raw = raw.get("tools") or {}
    if known_tools is not None:
        unknown = set(tools_raw) - set(known_tools)
        if unknown:
            raise GateConfigError(f"tools: policy for unknown tool(s) {sorted(unknown)} (no folder in tools/)")
    tools = {}
    for tool, cfg in tools_raw.items():
        cfg = cfg or {}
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
        override_file=override_file,
    )


def _parse_date(value: Any, where: str) -> dt.date:
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError as exc:
        raise GateConfigError(f"{where}: expires must be YYYY-MM-DD, got {value!r}") from exc


def load_exceptions(
    path: Path,
    policy: Policy,
    today: dt.date,
    known_tools: Iterable[str] | None = None,
    scope_repo: str | None = None,
) -> tuple[list[ExceptionRule], list[ExceptionRule]]:
    """Return (active, expired). Invalid entries raise GateConfigError.

    scope_repo: for per-app files (policies/exceptions/<app>.yaml) every entry is
    restricted to that app, whatever its `repos:` field says.
    """
    if not path.exists():
        return [], []
    raw = _load_yaml(path) or {}
    entries = raw.get("exceptions") or []
    if not isinstance(entries, list):
        raise GateConfigError(f"{path}: 'exceptions' must be a list")
    known = set(known_tools) if known_tools is not None else None

    active, expired, errors = [], [], []
    latest_allowed = today + dt.timedelta(days=policy.max_exception_days)
    for i, entry in enumerate(entries, start=1):
        where = f"{path.name} entry #{i}"
        if not isinstance(entry, dict):
            errors.append(f"{where}: must be a mapping")
            continue
        tool = str(entry.get("tool", "")).lower()
        if not tool or (known is not None and tool not in known):
            errors.append(f"{where}: unknown tool {tool!r}")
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
            errors.append(f"{where}: {tool} exceptions must use 'fingerprint' (a rule-wide exception would hide every finding of that rule)")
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
        if scope_repo:
            repos = [scope_repo]
        rule = ExceptionRule(
            index=i,
            source=path.name if not scope_repo else f"exceptions/{path.name}",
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
        raise GateConfigError(f"invalid exceptions in {path}:\n  - " + "\n  - ".join(errors))
    return active, expired


def load_switches(
    path: Path,
    today: dt.date,
    known_tools: Iterable[str] | None = None,
    known_apps: Iterable[str] | None = None,
) -> tuple[list[Switch], list[Switch]]:
    """Return (active, expired) kill switches. Invalid entries raise GateConfigError."""
    if not path.exists():
        return [], []
    raw = _load_yaml(path) or {}
    entries = raw.get("switches") or []
    if not isinstance(entries, list):
        raise GateConfigError(f"{path}: 'switches' must be a list")
    tools = set(known_tools) if known_tools is not None else None
    apps = set(known_apps) if known_apps is not None else None
    latest_allowed = today + dt.timedelta(days=MAX_SWITCH_DAYS)
    active, expired, errors = [], [], []
    for i, entry in enumerate(entries, start=1):
        where = f"{path.name} entry #{i}"
        if not isinstance(entry, dict):
            errors.append(f"{where}: must be a mapping")
            continue
        unknown = set(entry) - {"app", "tool", "rule", "action", "reason", "approved_by", "expires", "ticket"}
        if unknown:
            errors.append(f"{where}: unknown key(s) {sorted(unknown)}")
            continue
        missing = [k for k in ("action", "reason", "approved_by", "expires") if entry.get(k) in (None, "")]
        if missing:
            errors.append(f"{where}: missing required field(s) {missing}")
            continue
        # YAML 1.1 reads an unquoted `off` as the boolean false
        action = "off" if entry["action"] is False else str(entry["action"]).lower()
        app = str(entry["app"]) if entry.get("app") else None
        tool = str(entry["tool"]).lower() if entry.get("tool") else None
        rule = str(entry["rule"]) if entry.get("rule") else None
        if action not in SWITCH_ACTIONS:
            errors.append(f"{where}: action must be one of {SWITCH_ACTIONS}")
            continue
        if not app and not tool:
            errors.append(f"{where}: needs 'app' and/or 'tool' (a switch for everything is not allowed)")
            continue
        if rule and not tool:
            errors.append(f"{where}: 'rule' requires 'tool'")
            continue
        if action == "off" and not tool:
            errors.append(f"{where}: action 'off' needs a 'tool' - use action 'audit' for a whole app")
            continue
        if tool and tools is not None and tool not in tools:
            errors.append(f"{where}: unknown tool {tool!r}")
            continue
        if app and apps is not None and app not in apps:
            errors.append(f"{where}: unknown app {app!r} (not in apps/registry.yaml)")
            continue
        try:
            expires = _parse_date(entry["expires"], where)
        except GateConfigError as exc:
            errors.append(str(exc))
            continue
        if expires > latest_allowed:
            errors.append(f"{where}: expires {expires} is more than {MAX_SWITCH_DAYS} days ahead (latest allowed {latest_allowed})")
            continue
        sw = Switch(index=i, action=action, reason=str(entry["reason"]), approved_by=str(entry["approved_by"]),
                    expires=expires, app=app, tool=tool, rule=rule,
                    ticket=str(entry["ticket"]) if entry.get("ticket") else None)
        (expired if expires < today else active).append(sw)
    if errors:
        raise GateConfigError(f"invalid kill switches in {path}:\n  - " + "\n  - ".join(errors))
    return active, expired


# --------------------------------------------------------------------------- #
# Report parsers - each returns (findings, notes)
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
    if p.startswith("file://"):
        p = p[len("file://"):]
    for prefix in ("./", "/src/"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    return p


def parse_gitleaks(tool: str, data: Any) -> tuple[list[Finding], list[str]]:
    if data is None:
        return [], []
    if not isinstance(data, list):
        raise ReportError(f"{tool}.json: expected a JSON array")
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
                tool=tool,
                rule_id=rule,
                severity="CRITICAL",  # every secret is critical
                native_severity="SECRET",
                title=str(item.get("Description") or rule),
                path=path,
                line=line if isinstance(line, int) else None,
                fingerprints=tuple(fps),
                commit=item.get("Commit") or None,
            )
        )
    return findings, []


def parse_semgrep(tool: str, data: Any) -> tuple[list[Finding], list[str]]:
    if data is None:
        raise ReportError(f"{tool}.json is empty")
    if not isinstance(data, dict) or "results" not in data:
        raise ReportError(f"{tool}.json: expected an object with 'results'")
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
                tool=tool,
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
        msg = " ".join(str(err.get("message") or err.get("type") or "error").split())
        notes.append(f"{tool} {level}: {msg[:300]}")
    return findings, notes


def parse_trivy(tool: str, data: Any) -> tuple[list[Finding], list[str]]:
    if data is None:
        raise ReportError(f"{tool}.json is empty")
    if not isinstance(data, dict):
        raise ReportError(f"{tool}.json: expected a JSON object")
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
                    tool=tool,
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
        # Secrets found in files (e.g. baked into image layers)
        for sec in result.get("Secrets") or []:
            rule = str(sec.get("RuleID") or "secret")
            sev = str(sec.get("Severity") or "CRITICAL").upper()
            line = sec.get("StartLine")
            findings.append(
                Finding(
                    tool=tool,
                    rule_id=rule,
                    severity=sev if sev in SEVERITIES else "UNKNOWN",
                    native_severity=f"SECRET {sev}",
                    title=str(sec.get("Title") or sec.get("Category") or rule)[:300],
                    path=target,
                    line=line if isinstance(line, int) else None,
                    fingerprints=(f"{rule}:{target}:{line}",),
                )
            )
        # Misconfigurations (only failed checks)
        for mis in result.get("Misconfigurations") or []:
            if str(mis.get("Status") or "FAIL").upper() != "FAIL":
                continue
            rule = str(mis.get("ID") or mis.get("AVDID") or "misconfig")
            sev = str(mis.get("Severity") or "UNKNOWN").upper()
            line = (mis.get("CauseMetadata") or {}).get("StartLine")
            findings.append(
                Finding(
                    tool=tool,
                    rule_id=rule,
                    severity=sev if sev in SEVERITIES else "UNKNOWN",
                    native_severity=sev,
                    title=str(mis.get("Title") or rule)[:300],
                    path=target,
                    line=line if isinstance(line, int) else None,
                    fingerprints=(f"{rule}:{target}:{line}",),
                    url=mis.get("PrimaryURL"),
                )
            )
    return findings, []


def _security_severity(props: Any) -> float | None:
    if not isinstance(props, dict):
        return None
    value = props.get("security-severity")
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "INFO"


def parse_sarif(tool: str, data: Any) -> tuple[list[Finding], list[str]]:
    """Generic SARIF 2.1.0 parser.

    Severity: `security-severity` (CVSS-like score, GitHub convention) on the
    result or its rule; otherwise the SARIF level (result level, then the rule's
    defaultConfiguration.level, then "warning" as SARIF specifies).
    Tool-side suppressions (inline ignore comments) are NOT honoured.
    """
    if data is None:
        raise ReportError(f"{tool}.json is empty")
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise ReportError(f"{tool}.json: expected a SARIF document with a 'runs' array")
    findings, notes = [], []
    for run in data["runs"]:
        driver = ((run.get("tool") or {}).get("driver")) or {}
        rules = driver.get("rules") or []
        rules_by_id = {r.get("id"): r for r in rules if isinstance(r, dict)}
        for res in run.get("results") or []:
            rule_id = res.get("ruleId") or (res.get("rule") or {}).get("id")
            rule = None
            idx = res.get("ruleIndex")
            if isinstance(idx, int) and 0 <= idx < len(rules):
                rule = rules[idx]
                rule_id = rule_id or rule.get("id")
            rule = rule or rules_by_id.get(rule_id) or {}
            rule_id = str(rule_id or "unknown-rule")

            score = _security_severity(res.get("properties"))
            if score is None:
                score = _security_severity(rule.get("properties"))
            level = str(
                res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            ).lower()
            if score is not None:
                severity, native = _score_to_severity(score), f"score {score:g}"
            else:
                severity, native = SARIF_LEVEL_MAP.get(level, "UNKNOWN"), level

            path, line = "", None
            locs = res.get("locations") or []
            if locs:
                phys = (locs[0] or {}).get("physicalLocation") or {}
                path = _clean_path((phys.get("artifactLocation") or {}).get("uri"))
                start = (phys.get("region") or {}).get("startLine")
                line = start if isinstance(start, int) else None

            message = (res.get("message") or {}).get("text") or (rule.get("shortDescription") or {}).get("text") or rule_id
            message = " ".join(str(message).split())
            url = rule.get("helpUri")
            findings.append(
                Finding(
                    tool=tool,
                    rule_id=rule_id,
                    severity=severity,
                    native_severity=native,
                    title=message[:300],
                    path=path,
                    line=line,
                    fingerprints=(f"{rule_id}:{path}:{line}",),
                    url=url if isinstance(url, str) else None,
                )
            )
            if res.get("suppressions"):
                notes.append(f"{tool}: tool-side suppression ignored for {rule_id} at {path}:{line}")
        for inv in run.get("invocations") or []:
            if inv.get("executionSuccessful") is False:
                notes.append(f"{tool}: invocation reported executionSuccessful=false")
    return findings, notes


PARSERS = {"gitleaks": parse_gitleaks, "semgrep": parse_semgrep, "trivy": parse_trivy, "sarif": parse_sarif}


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
    switches: list[Switch] = dataclasses.field(default_factory=list)
    target: str = "source"


def classify(f: Finding, tp: ToolPolicy) -> str:
    if f.severity in tp.fail_on:
        if tp.unfixed_is_warning and f.package and not f.fixed_version:
            return "warning"
        return "blocking"
    if f.severity in tp.warn_on:
        return "warning"
    return "info"


def evaluate(
    reports_dir: Path,
    policy: Policy,
    tools: dict[str, str],
    active_exceptions: list[ExceptionRule],
    expired_exceptions: list[ExceptionRule],
    mode: str,
    repo_name: str,
    context: dict[str, Any],
    switches: Iterable[Switch] = (),
    target: str = "source",
) -> GateResult:
    """tools: {name: format} of the tools that were supposed to run, in order."""
    findings: list[Finding] = []
    tool_errors: list[str] = []
    notes: list[str] = []
    tools_run: list[str] = []
    app_switches = [s for s in switches if s.applies_to_app(repo_name)]
    used_switches: list[Switch] = []

    def use(sw: Switch) -> Switch:
        if sw not in used_switches:
            used_switches.append(sw)
        return sw

    for tool, fmt in tools.items():
        off = next((s for s in app_switches if s.turns_off_tool(tool)), None)
        if off:
            use(off)
            notes.append(f"{tool} is switched off by {off.ref} - not evaluated")
            continue
        tp = policy.tools.get(tool)
        if tp is None:
            tool_errors.append(f"{tool}: no policy in security-gates.yaml - add tools.{tool} with fail_on/warn_on")
            continue
        if not tp.enabled:
            notes.append(f"{tool} ran but is disabled in the policy - its findings are ignored")
            continue
        tools_run.append(tool)

        status_file = reports_dir / f"{tool}.status"
        if not status_file.exists():
            tool_errors.append(f"{tool}: scanner did not run (no {status_file.name})")
            continue
        status = status_file.read_text(encoding="utf-8").strip()
        if status != "0":
            tool_errors.append(f"{tool}: scanner exited with code {status or '?'} - see the 'Scan: {tool}' step log")
            continue
        try:
            tool_findings, tool_notes = PARSERS[fmt](tool, _read_json(reports_dir / f"{tool}.json"))
        except ReportError as exc:
            tool_errors.append(f"{tool}: {exc}")
            continue
        notes.extend(tool_notes)

        for f in tool_findings:
            exc = next((e for e in active_exceptions if e.matches(f, repo_name)), None)
            rule_off = next((s for s in app_switches if s.action == "off" and s.rule and s.matches(f)), None)
            if exc:
                f.status, f.exception_ref = "suppressed", exc.ref
            elif rule_off:
                f.status, f.exception_ref = "suppressed", use(rule_off).ref
            else:
                f.status = classify(f, tp)
                audit = next((s for s in app_switches if s.action == "audit" and s.matches(f)), None)
                if f.status == "blocking" and audit:
                    f.status, f.exception_ref = "warning", f"downgraded by {use(audit).ref}"
            findings.append(f)

    for s in app_switches:
        # report every switch in effect for this app, even if nothing matched
        if s.tool is None or s.tool in tools:
            use(s)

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
        switches=used_switches,
        target=target,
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
    if f.package:
        fix = f.fixed_version or "no fix yet"
        return f"{f.package} {f.installed_version} -> {fix}: {f.title}"
    if f.commit:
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
        f"| Mode | {result.mode} ({result.enforcement}), target: {result.target} |",
        f"| Scanned | {_md(ctx.get('description', '-'))} |",
        f"| Commit | {_md(ctx.get('target_sha', '-'))} |",
        f"| Tools | {_md(', '.join(ctx.get('tools') or result.tools_run))} |",
        f"| History scope | {_md(ctx.get('history_scope', '-'))} |",
        f"| Diff-aware scope | {_md(ctx.get('baseline_scope', '-'))} |",
    ]
    if ctx.get("policy_override"):
        lines.append(f"| Policy override | policies/repos/{_md(ctx['policy_override'])} |")
    lines.append("")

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
            "Suppressions must be requested as exceptions in cisd-security (`policies/exceptions*.yaml`).",
            "",
        ]
        lines += [f"- `{_md(p)}`" for p in neutralized]
        lines.append("")

    if result.switches:
        lines += ["### Kill switches in effect (approved by the security team)", ""]
        lines += [f"- {_md(s.ref)} - {_md(s.reason)} (approved by {_md(s.approved_by)})" for s in result.switches]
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
        "request a time-boxed exception from the security team (cisd-security `policies/exceptions*.yaml`).",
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
    out = [f"Security gate ({result.target}): {DECISION_LABEL[result.decision]}  [mode={result.mode}, {result.enforcement}]"]
    for tool, c in counts_by_tool(result).items():
        out.append(f"  {tool:<10} blocking={c['blocking']:<4} warning={c['warning']:<4} info={c['info']:<4} suppressed={c['suppressed']}")
    for e in result.tool_errors:
        out.append(f"  ERROR: {e}")
    for s in result.switches:
        out.append(f"  SWITCH: {s.ref} - {s.reason}")
    for f in _sorted(result.findings):
        if f.status == "blocking":
            out.append(f"  BLOCK [{f.tool}] {f.severity:<8} {f.rule_id} @ {f.location} - {_details(f)}")
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _split_tools(values: list[str] | None) -> list[str]:
    out: list[str] = []
    for v in values or []:
        out += [t for t in re.split(r"[,\s]+", v) if t]
    return out


def load_configuration(args: argparse.Namespace, today: dt.date):
    known = discover_tools(args.tools_dir)
    policy = load_policy(args.policy, args.repo_policy, known_tools=known)
    active: list[ExceptionRule] = []
    expired: list[ExceptionRule] = []
    for path in args.exceptions or []:
        a, e = load_exceptions(path, policy, today, known_tools=known)
        active += a
        expired += e
    for path in args.repo_exceptions or []:
        a, e = load_exceptions(path, policy, today, known_tools=known, scope_repo=args.repo_name or None)
        active += a
        expired += e
    switches: list[Switch] = []
    if args.switches:
        switches, _ = load_switches(args.switches, today, known_tools=known)
    return known, policy, active, expired, switches


def _read_float(path: Path) -> float | None:
    try:
        return round(float(path.read_text(encoding="utf-8").strip()), 1)
    except (OSError, ValueError):
        return None


def build_metrics(result: GateResult, reports_dir: Path, tools: Iterable[str], exceptions_used: int) -> dict[str, Any]:
    """Telemetry record written next to the reports (metrics.json).

    One record per gate run: aggregate the security-reports artifacts (or the
    compliance audit) to follow durations, decisions and switch usage."""
    env = os.environ
    counts = counts_by_tool(result)
    return {
        "schema": 1,
        "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "app": result.context.get("repo_name"),
        "target": result.target,
        "mode": result.mode,
        "enforcement": result.enforcement,
        "decision": result.decision,
        "envelope_version": env.get("CISD_ENVELOPE_VERSION") or None,
        "pipeline": {
            "project": env.get("SYSTEM_TEAMPROJECT"),
            "definition": env.get("BUILD_DEFINITIONNAME"),
            "definition_id": env.get("SYSTEM_DEFINITIONID"),
            "run_id": env.get("BUILD_BUILDID"),
            "reason": env.get("BUILD_REASON"),
            "stage": env.get("SYSTEM_STAGENAME"),
        },
        "commit": result.context.get("target_sha"),
        "tools": {
            t: {"duration_seconds": _read_float(reports_dir / f"{t}.duration"), **counts.get(t, {})}
            for t in tools
        },
        "tool_errors": len(result.tool_errors),
        "exceptions_applied": exceptions_used,
        "switches": [s.ref for s in result.switches],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--policy", required=True, type=Path, help="policies/security-gates.yaml")
    ap.add_argument("--repo-policy", type=Path, help="optional per-app override (ignored if missing)")
    ap.add_argument("--exceptions", type=Path, action="append", help="exceptions file (repeatable, missing files are ignored)")
    ap.add_argument("--repo-exceptions", type=Path, action="append", help="per-app exceptions file, entries scoped to --repo-name")
    ap.add_argument("--tools-dir", required=True, type=Path, help="tools/ directory with the scanner plugins")
    ap.add_argument("--tools", nargs="+", help="tools that ran, in order (space/comma separated)")
    ap.add_argument("--reports-dir", type=Path)
    ap.add_argument("--mode", choices=MODES)
    ap.add_argument("--repo-name", default="")
    ap.add_argument("--switches", type=Path, help="policies/switches.yaml (missing file = no switches)")
    ap.add_argument("--target", choices=TARGETS, default="source", help="what was scanned (labels the summary and metrics)")
    ap.add_argument("--today", help="override today's date (YYYY-MM-DD), for tests")
    ap.add_argument("--validate-only", action="store_true", help="only validate tools, policy and exceptions")
    args = ap.parse_args(argv)

    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
    in_azure = os.environ.get("TF_BUILD", "").lower() == "true"

    def config_error(exc: Exception) -> int:
        print(f"Security gate configuration error: {exc}", file=sys.stderr)
        if in_azure:
            print(f"##vso[task.logissue type=error]{_vso_escape_msg('[security-gate] ' + str(exc))}")
        return EXIT_ERROR

    try:
        known, policy, active, expired, switches = load_configuration(args, today)
        run_tools = _split_tools(args.tools)
        unknown = [t for t in run_tools if t not in known]
        if unknown:
            raise GateConfigError(f"unknown tool(s) {unknown}; available: {sorted(known)}")
    except GateConfigError as exc:
        return config_error(exc)

    if args.validate_only:
        missing = sorted(set(known) - set(policy.tools))
        print(f"Tools: {', '.join(f'{k} ({v})' for k, v in known.items())}")
        print(f"Policy OK{' (override ' + policy.override_file + ')' if policy.override_file else ''}. "
              f"Exceptions: {len(active)} active, {len(expired)} expired.")
        if missing:
            print(f"  note: no policy yet for {missing} - these tools cannot be enabled for any app")
        for e in expired:
            print(f"  expired: {e.ref} - {e.reason}")
        return EXIT_PASS

    if not args.reports_dir or not args.mode or args.tools is None:
        ap.error("--reports-dir, --mode and --tools are required unless --validate-only is used")
    args.reports_dir.mkdir(parents=True, exist_ok=True)

    context: dict[str, Any] = {}
    ctx_file = args.reports_dir / "scan-context.json"
    if ctx_file.exists():
        try:
            context = json.loads(ctx_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            context = {}
    repo_name = args.repo_name or context.get("repo_name", "")
    context.setdefault("repo_name", repo_name)
    if policy.override_file:
        context["policy_override"] = policy.override_file

    tools = {t: known[t] for t in run_tools}
    result = evaluate(args.reports_dir, policy, tools, active, expired, args.mode, repo_name, context,
                      switches=switches, target=args.target)
    if not run_tools:
        result.notes.append("no scanner enabled for this target (all switched off or none configured)")

    summary_md = args.reports_dir / "security-summary.md"
    summary_md.write_text(render_markdown(result, policy.max_annotations), encoding="utf-8")
    (args.reports_dir / "gate-result.json").write_text(
        json.dumps(
            {
                "decision": result.decision,
                "target": result.target,
                "mode": result.mode,
                "enforcement": result.enforcement,
                "context": context,
                "counts": counts_by_tool(result),
                "tool_errors": result.tool_errors,
                "switches": [s.ref for s in result.switches],
                "findings": [f.to_dict() for f in _sorted(result.findings)],
            },
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )

    used = sum(1 for f in result.findings if f.status == "suppressed" and f.exception_ref and not f.exception_ref.startswith("switches"))
    (args.reports_dir / "metrics.json").write_text(
        json.dumps(build_metrics(result, args.reports_dir, run_tools, used), indent=2), encoding="utf-8")

    print(render_console(result))
    if in_azure:
        emit_azure_annotations(result, policy.max_annotations)
        print(f"##vso[task.uploadsummary]{summary_md.resolve()}")
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
