#!/usr/bin/env python3
"""Onboard an app from apps/registry.yaml into Azure DevOps with the Azure CLI.

    # 1. preview (default): prints the az commands, changes nothing
    python scripts/onboard_azure.py --org https://dev.azure.com/acme --sec-project Security --app dev-02
    # 2. apply
    python scripts/onboard_azure.py --org https://dev.azure.com/acme --sec-project Security --app dev-02 --apply

What it does (idempotent - existing pipelines / policies are reused):
  1. creates the 3 pipelines sec-<app>-{pr,ci,full} from apps/<app>/*.yml of the
     sec-01 repo, in folder \\security\\<app> of the APP'S project
  2. adds the Build Validation policy (Required, automatic, expires when the
     target branch is updated) on the app's default branch -> security-pr

Why the app's project: a Build Validation policy can only reference a pipeline
of the same project as the repository. When the app lives in another project
than sec-01, the pipelines are created there and read their YAML from sec-01
(cross-project). See docs/setup-azure-devops.md section "App in another project".

Still manual (one click, see docs/setup-azure-devops.md section 4): the first run
of each pipeline asks to "Permit" access to the app repository.

Prerequisites: az CLI + azure-devops extension (`az extension add -n azure-devops`),
`az login` (or AZURE_DEVOPS_EXT_PAT), permission to create pipelines in the
security project and to edit branch policies of the app repository, and the
generated files already merged into sec-01's default branch.

NOTE: written against the documented az devops commands but not yet run against
a real organisation - run without --apply first and review the commands.
"""
from __future__ import annotations

import argparse
import json
import shlex
import shutil
from urllib.parse import quote
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODES = ("pr", "ci", "full")
# On Windows the Azure CLI is az.cmd, which subprocess only finds by full path.
AZ = shutil.which("az") or "az"


class Runner:
    def __init__(self, apply: bool, org: str):
        self.apply = apply
        self.org = org

    def az(self, *args: str, query: str | None = None, placeholder: str = "<value>") -> str:
        cmd = [AZ, *args, "--organization", self.org, "--output", "tsv" if query else "none"]
        if query:
            cmd += ["--query", query]
        print("$ az " + " ".join(shlex.quote(c) for c in cmd[1:]))
        if not self.apply:
            return placeholder
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise SystemExit(f"az failed ({proc.returncode}): {proc.stderr.strip()}")
        return proc.stdout.strip()

    def az_read(self, *args: str, query: str) -> str:
        """Read-only lookups are executed even in preview mode when possible."""
        cmd = [AZ, *args, "--organization", self.org, "--output", "tsv", "--query", query]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True)
        except OSError:
            return ""
        return proc.stdout.strip() if proc.returncode == 0 else ""


def describe(app: str, registry: str | None = None) -> dict:
    cmd = [sys.executable, str(ROOT / "scripts" / "generate_pipelines.py"), "--describe", app]
    if registry:
        cmd += ["--registry", registry]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr.strip())
    return json.loads(proc.stdout)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--org", required=True, help="https://dev.azure.com/<org>")
    ap.add_argument("--sec-project", required=True, help="project that holds the sec-01 repository")
    ap.add_argument("--sec-repo", default="sec-01")
    ap.add_argument("--sec-branch", default="main")
    ap.add_argument("--app", required=True, help="app name in apps/registry.yaml")
    ap.add_argument("--apply", action="store_true", help="execute the commands (default: preview only)")
    ap.add_argument("--registry", help="alternative apps/registry.yaml (tests)")
    args = ap.parse_args()

    cfg = describe(args.app, args.registry)
    run = Runner(args.apply, args.org)
    folder = f"\\security\\{cfg['name']}"
    org = args.org.rstrip("/")
    # Pipelines always live in the app's project (Build Validation needs it).
    pipe_project = cfg["project"]
    cross_project = pipe_project.lower() != args.sec_project.lower()
    # A YAML repo in another project is referenced by its clone URL.
    sec_repo_ref = f"{org}/{quote(args.sec_project)}/_git/{quote(args.sec_repo)}" if cross_project else args.sec_repo
    print(f"# Onboarding {cfg['name']} ({cfg['project']}/{cfg['repository']}) - {'APPLY' if args.apply else 'PREVIEW'}")
    if cross_project:
        print(f"# Cross-project: pipelines are created in '{pipe_project}' and read their YAML from "
              f"'{args.sec_project}/{args.sec_repo}'")
    print()

    pipeline_ids: dict[str, str] = {}
    for mode in MODES:
        p = cfg["pipelines"][mode]
        existing = run.az_read("pipelines", "show", "--name", p["name"], "--folder-path", folder,
                               "--project", pipe_project, query="id")
        if existing:
            print(f"# pipeline {p['name']} already exists (id {existing})")
            pipeline_ids[mode] = existing
            continue
        pipeline_ids[mode] = run.az(
            "pipelines", "create",
            "--name", p["name"],
            "--folder-path", folder,
            "--project", pipe_project,
            "--repository", sec_repo_ref,
            "--repository-type", "tfsgit",
            "--branch", args.sec_branch,
            "--yml-path", p["yaml"],
            "--skip-first-run", "true",
            query="id", placeholder=f"<{p['name']}-id>",
        )

    repo_id = run.az_read("repos", "show", "--repository", cfg["repository"], "--project", cfg["project"], query="id") \
        or f"<{cfg['repository']}-repo-id>"
    policy_exists = run.az_read(
        "repos", "policy", "list", "--repository-id", repo_id, "--branch", cfg["default_branch"],
        "--project", cfg["project"],
        query=f"[?type.displayName=='Build' && settings.buildDefinitionId==`{pipeline_ids['pr']}`].id | [0]",
    ) if not repo_id.startswith("<") and not pipeline_ids["pr"].startswith("<") else ""
    if policy_exists:
        print(f"# build validation policy already exists (id {policy_exists})")
    else:
        run.az(
            "repos", "policy", "build", "create",
            "--project", cfg["project"],
            "--repository-id", repo_id,
            "--branch", cfg["default_branch"],
            "--build-definition-id", pipeline_ids["pr"],
            "--display-name", "Security gate",
            "--blocking", "true",
            "--enabled", "true",
            "--manual-queue-only", "false",
            "--queue-on-source-update-only", "false",
            "--valid-duration", "0",
        )

    steps = [f"#  - grant 'Read' on {cfg['project']}/{cfg['repository']} to the build service identity of '{pipe_project}'"]
    if cross_project:
        steps.append(f"#  - cross-project: give '{pipe_project} Build Service ({org.rsplit('/', 1)[-1]})' access to project "
                     f"'{args.sec_project}' and 'Read' on the {args.sec_repo} repository")
        steps.append(f"#  - in '{pipe_project}', deny 'Edit build pipeline' on folder \\security to non-security users")
    print(
        "\n# Remaining manual steps:\n" + "\n".join(steps) + "\n"
        "#  - open each new pipeline once and click 'Permit' for the repository resource\n"
        f"#  - open a test PR to {cfg['default_branch']} and check the 'Security gate' policy runs\n"
        "#  (details: docs/setup-azure-devops.md sections 4-7)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
