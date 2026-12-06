#!/usr/bin/env python3
"""Resolve, at RUN time, how an application is scanned.

Called by the first step of every security job (modules/steps/resolve.yml).
Everything that decides how strict the scan is comes from cicd-security
(apps/registry.yaml + policies/switches.yaml), never from the pipeline that
calls the modules: an app team that owns its azure-pipelines.yml only passes
its app name, and that name is checked against the repository that is running.

  python3 scripts/resolve_app.py --app dev-01 --target source --mode auto

Configuration (registry, policies, switches) is read from --config-dir
($CICD_CONFIG_DIR: the default branch of cicd-security, fetched by
scripts/load-config.sh), code and tools from the pinned release this script
belongs to. If that configuration is missing or uses a schema version this
release does not support, the release's own configuration is used instead and
CICD_CONFIG_DIR is pointed at it, so the gate reads the same files.

Outputs (pipeline variables, also written to --env-file for local tests):
  APP_NAME, SCAN_MODE, DEFAULT_BRANCH, SCAN_TOOLS, SCAN_TOOLS_PADDED,
  IMAGE_REQUIRED, CICD_SETTINGS_FILE, CICD_CONFIG_DIR
and $REPORT_DIR/resolved.json (recorded in the security-reports artifact).

The settings file (CICD_SETTINGS_FILE) assigns EVERY knob a scanner plugin
reads (TOOL_SETTINGS in tools/*/tool.env + the global knobs below), with the
registry value or an empty value (= the plugin's built-in default). The scan
scripts source it, so a variable injected by the calling pipeline (for example
TRIVY_CACHE_DIR pointing to a doctored vulnerability database, or
ALLOW_INLINE_SUPPRESSIONS=true) is always overwritten.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shlex
import sys
import urllib.parse
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_pipelines as gen  # noqa: E402
import security_gate as gate  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
known_knobs = gen.known_knobs


def repo_id_from_url(url: str) -> str:
    """'project/repo' (lower-case, URL-decoded) of an Azure Repos URL, or 'repo'."""
    u = (url or "").rstrip("/")
    if u.endswith(".git"):
        u = u[:-4]
    repo = u.rsplit("/", 1)[-1]
    project = ""
    if "/_git/" in u:
        project = u.split("/_git/", 1)[0].rsplit("/", 1)[-1]
    out = f"{project}/{repo}" if project else repo
    return urllib.parse.unquote(out).lower()


def same_repo(a: str, b: str) -> bool:
    if "/" in a and "/" in b:
        return a == b
    return a.rsplit("/", 1)[-1] == b.rsplit("/", 1)[-1]


def resolve_mode(requested: str, build_reason: str) -> str:
    if requested != "auto":
        return requested
    return "pr" if build_reason == "PullRequest" else "ci"


def _val(v: str | None) -> str:
    """Azure leaves undefined macros such as $(Build.Repository.Uri) as literal text."""
    v = v or ""
    return "" if v.startswith("$(") else v


class ConfigVersionError(Exception):
    """The configuration uses a schema this release does not understand (or is missing)."""


def warn(msg: str) -> None:
    if os.environ.get("TF_BUILD", "").lower() == "true":
        print(f"##vso[task.logissue type=warning][security] {msg}")
    print(f"WARNING: {msg}", file=sys.stderr)


def load_config(config_dir: Path, known_tools: dict[str, str], today: dt.date):
    """(registry, active switches) from config_dir; ConfigVersionError when unusable by this release."""
    registry_file = config_dir / "apps" / "registry.yaml"
    policies = config_dir / "policies"
    if not registry_file.exists() or not (policies / "security-gates.yaml").exists():
        raise ConfigVersionError(f"no configuration in {config_dir}")
    for path, supported in ((registry_file, gen.REGISTRY_VERSION), (policies / "security-gates.yaml", 1)):
        try:
            version = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("version")
        except yaml.YAMLError as exc:
            raise gen.RegistryError(f"{path} is not valid YAML: {exc}") from exc
        if version != supported:
            raise ConfigVersionError(f"{path.relative_to(config_dir).as_posix()} has schema version {version!r}, "
                                     f"this envelope release supports {supported}")
    registry = gen.load_registry(registry_file, known_tools)
    gate.load_policy(policies / "security-gates.yaml", known_tools=known_tools)
    switches, _ = gate.load_switches(policies / "switches.yaml", today, known_tools=known_tools,
                                     known_apps=[a.name for a in registry.apps])
    return registry, switches


def setvar(name: str, value: str, env_lines: list[str]) -> None:
    os.environ[name] = value
    if os.environ.get("TF_BUILD", "").lower() == "true":
        print(f"##vso[task.setvariable variable={name}]{value}")
        print(f"##vso[task.setvariable variable={name};isOutput=true]{value}")
    env_lines.append(f"{name}={value}")


def fail(msg: str) -> int:
    if os.environ.get("TF_BUILD", "").lower() == "true":
        print(f"##vso[task.logissue type=error][security] {msg}")
    print(f"ERROR: {msg}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--app", required=True)
    ap.add_argument("--target", choices=gate.TARGETS, required=True)
    ap.add_argument("--mode", choices=("auto", *gate.MODES), default="auto")
    ap.add_argument("--config-dir", type=Path, default=None,
                    help="directory with apps/registry.yaml + policies/ (default $CICD_CONFIG_DIR, else this release)")
    ap.add_argument("--tools-dir", type=Path, default=ROOT / "tools")
    ap.add_argument("--repo-url", default=os.environ.get("APP_URL", ""),
                    help="URL of the repository being scanned (identity check); default $APP_URL")
    ap.add_argument("--settings-file", type=Path,
                    help="where to write the settings (default $AGENT_TEMPDIRECTORY/cicd-settings-<target>.env)")
    ap.add_argument("--env-file", type=Path, help="also write the variables as KEY=VALUE lines (tests)")
    ap.add_argument("--today")
    args = ap.parse_args(argv)
    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()

    known_tools = gate.discover_tools(args.tools_dir)
    env_lines: list[str] = []
    config_dir = args.config_dir or Path(_val(os.environ.get("CICD_CONFIG_DIR")) or ROOT)
    try:
        registry, switches = load_config(config_dir, known_tools, today)
    except ConfigVersionError as exc:
        warn(f"{exc} - using the configuration of this envelope release instead")
        config_dir = ROOT
        try:
            registry, switches = load_config(config_dir, known_tools, today)
        except (ConfigVersionError, gen.RegistryError, gate.GateConfigError) as exc2:
            return fail(str(exc2))
    except (gen.RegistryError, gate.GateConfigError) as exc:
        return fail(str(exc))
    app = registry.app(args.app)
    if app is None:
        return fail(f"application {args.app!r} is not registered in cicd-security apps/registry.yaml - "
                    "ask the security team to onboard it")

    # The calling pipeline chooses appName; make sure it is really that app's
    # repository (otherwise dev-02 could claim to be an app in audit mode).
    repo_url = _val(args.repo_url)
    if not repo_url:
        return fail("cannot verify which repository is scanned (APP_URL is empty)")
    actual = repo_id_from_url(repo_url)
    expected = app.repo_path.lower()
    if not same_repo(actual, expected):
        return fail(f"this pipeline scans repository '{actual}' but appName '{app.name}' is registered for "
                    f"'{expected}'. Use the appName of this repository (apps/registry.yaml in cicd-security).")

    mode = resolve_mode(args.mode, _val(os.environ.get("BUILD_REASON")))
    candidate = app.tools if args.target == "source" else app.image["tools"]
    app_switches = [s for s in switches if s.applies_to_app(app.name)]
    switched_off = [t for t in candidate if any(s.turns_off_tool(t) for s in app_switches)]
    tools = [t for t in candidate if t not in switched_off]
    for t in switched_off:
        sw = next(s for s in app_switches if s.turns_off_tool(t))
        print(f"##vso[task.logissue type=warning][security] {t} is switched off: {sw.ref} - {sw.reason}"
              if os.environ.get("TF_BUILD", "").lower() == "true" else f"WARNING: {t} switched off ({sw.ref})")

    knobs = known_knobs(args.tools_dir)
    unknown = sorted(set(app.settings) - set(knobs))
    if unknown:
        return fail(f"apps/registry.yaml settings {unknown} are not read by any tool "
                    f"(declare them in TOOL_SETTINGS of the plugin's tool.env)")
    settings_file = args.settings_file or Path(
        _val(os.environ.get("AGENT_TEMPDIRECTORY")) or "/tmp") / f"cicd-settings-{args.target}.env"
    settings_file.parent.mkdir(parents=True, exist_ok=True)
    settings_file.write_text(
        "# Written by scripts/resolve_app.py - every knob is set, empty = plugin default\n"
        + "".join(f"{k}={shlex.quote(app.settings.get(k, ''))}\n" for k in knobs),
        encoding="utf-8",
    )

    setvar("APP_NAME", app.name, env_lines)
    setvar("CICD_CONFIG_DIR", str(config_dir), env_lines)
    setvar("SCAN_MODE", mode, env_lines)
    setvar("DEFAULT_BRANCH", app.default_branch, env_lines)
    setvar("SCAN_TOOLS", " ".join(tools), env_lines)
    setvar("SCAN_TOOLS_PADDED", f" {' '.join(tools)} ", env_lines)
    setvar("IMAGE_REQUIRED", "true" if app.image["required"] else "false", env_lines)
    setvar("CICD_SETTINGS_FILE", str(settings_file), env_lines)
    if args.env_file:
        with args.env_file.open("a", encoding="utf-8") as fh:
            fh.write("".join(line + "\n" for line in env_lines))

    report_dir = _val(os.environ.get("REPORT_DIR"))
    resolved = {
        "app": app.name,
        "repository": app.repo_path,
        "pipeline_type": app.pipeline,
        "target": args.target,
        "mode": mode,
        "tools": tools,
        "switched_off": switched_off,
        "switches": [s.ref for s in app_switches],
        "image_required": app.image["required"],
        "settings": {k: app.settings[k] for k in sorted(app.settings)},
    }
    if report_dir:
        Path(report_dir).mkdir(parents=True, exist_ok=True)
        (Path(report_dir) / "resolved.json").write_text(json.dumps(resolved, indent=2), encoding="utf-8")
    print(f"[security] app={app.name} repo={app.repo_path} target={args.target} mode={mode} "
          f"tools={' '.join(tools) or '(none)'} image_required={resolved['image_required']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
