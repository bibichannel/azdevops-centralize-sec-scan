#!/usr/bin/env python3
"""Onboard an app from apps/registry.yaml into Azure DevOps with the Azure CLI.

    # 1. preview (default): prints the az commands, changes nothing
    python scripts/onboard_azure.py --org https://dev.azure.com/acme --app dev-02 --pipeline-reviewers security-team@acme.com
    # 2. apply
    python scripts/onboard_azure.py --org https://dev.azure.com/acme --app dev-02 --pipeline-reviewers ... --apply

What it does (idempotent - existing pipelines / policies are reused):
  1. creates the SECURITY-OWNED pipelines from apps/<app>/security-*.yml of the
     cisd-security repo, in folder \\security\\<app>:
       - sec-<app>-pr    PR gate. In the APP's project, because a Build Validation
                         policy can only reference a pipeline of the repository's
                         own project (it still reads its YAML from cisd-security)
       - sec-<app>-full  weekly full scan, in the security project
       - sec-<app>-ci    push scan, only for `pipeline: managed` apps, security project
  2. Build Validation policy (Required) on the app's default branch -> sec-<app>-pr
  3. for `pipeline: envelope` apps: Required reviewer policy on the app's pipeline
     file (/azure-pipelines.yml): a change to it needs the Security team's approval
     (--pipeline-reviewers: e-mail / id of the security group, as accepted by
     `az repos policy required-reviewer create --required-reviewer-ids`)
See docs/setup-azure-devops.md.

Still manual (printed at the end): cross-project permissions, the first "Permit"
of each pipeline, and creating the app's own pipeline from /azure-pipelines.yml
(apps/<app>/app-pipeline.yml is the starter).

Prerequisites: az CLI + azure-devops extension (`az extension add -n azure-devops`),
`az login` (or AZURE_DEVOPS_EXT_PAT), permission to create pipelines and to edit
branch policies, and the generated files merged into cisd-security's default branch.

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
    ap.add_argument("--sec-project", help="project of the cisd-security repository (default: registry security.project)")
    ap.add_argument("--sec-repo", help="security repository (default: registry security.repository)")
    ap.add_argument("--pipeline-reviewers", help="security group e-mail / id: required reviewer of /azure-pipelines.yml")
    ap.add_argument("--pipeline-path", default="/azure-pipelines.yml")
    ap.add_argument("--sec-branch", default="main")
    ap.add_argument("--app", required=True, help="app name in apps/registry.yaml")
    ap.add_argument("--apply", action="store_true", help="execute the commands (default: preview only)")
    ap.add_argument("--registry", help="alternative apps/registry.yaml (tests)")
    args = ap.parse_args()

    cfg = describe(args.app, args.registry)
    args.sec_project = args.sec_project or cfg["security"]["project"]
    args.sec_repo = args.sec_repo or cfg["security"]["repository"]
    envelope = cfg["pipeline"] == "envelope"
    if envelope and not args.pipeline_reviewers:
        ap.error(f"{cfg['name']} has its own pipeline (pipeline: envelope): --pipeline-reviewers is required "
                 "so that changes to its pipeline file need the security team's approval")
    run = Runner(args.apply, args.org)
    folder = f"\\security\\{cfg['name']}"
    org = args.org.rstrip("/")
    app_project = cfg["project"]
    cross_project = app_project.lower() != args.sec_project.lower()
    # Only the PR pipeline must live next to the app repo (Build Validation is
    # project-scoped); CI and full stay in the security project.
    pipeline_project = {"pr": app_project, "ci": args.sec_project, "full": args.sec_project}
    modes = [m for m in MODES if m in cfg["pipelines"]]
    sec_repo_url = f"{org}/{quote(args.sec_project)}/_git/{quote(args.sec_repo)}"
    print(f"# Onboarding {cfg['name']} ({cfg['project']}/{cfg['repository']}) - {'APPLY' if args.apply else 'PREVIEW'}")
    if cross_project:
        print(f"# Cross-project: sec-{cfg['name']}-pr is created in '{app_project}' (reads its YAML from "
              f"'{args.sec_project}/{args.sec_repo}'); -ci and -full are created in '{args.sec_project}'")
    print()

    pipeline_ids: dict[str, str] = {}
    for mode in modes:
        p = cfg["pipelines"][mode]
        project = pipeline_project[mode]
        # A YAML repo in another project is referenced by its clone URL.
        sec_repo_ref = sec_repo_url if project.lower() != args.sec_project.lower() else args.sec_repo
        existing = run.az_read("pipelines", "show", "--name", p["name"], "--folder-path", folder,
                               "--project", project, query="id")
        if existing:
            print(f"# pipeline {p['name']} already exists (id {existing})")
            pipeline_ids[mode] = existing
            continue
        pipeline_ids[mode] = run.az(
            "pipelines", "create",
            "--name", p["name"],
            "--folder-path", folder,
            "--project", project,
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

    if envelope:
        reviewer_exists = run.az_read(
            "repos", "policy", "list", "--repository-id", repo_id, "--branch", cfg["default_branch"],
            "--project", cfg["project"],
            query=f"[?type.displayName=='Required reviewers' && contains(to_string(settings.filenamePatterns), '{args.pipeline_path}')].id | [0]",
        ) if not repo_id.startswith("<") else ""
        if reviewer_exists:
            print(f"# required reviewer policy on {args.pipeline_path} already exists (id {reviewer_exists})")
        else:
            run.az(
                "repos", "policy", "required-reviewer", "create",
                "--project", cfg["project"],
                "--repository-id", repo_id,
                "--branch", cfg["default_branch"],
                "--path-filter", args.pipeline_path,
                "--required-reviewer-ids", args.pipeline_reviewers,
                "--message", "Pipeline changes need Security team approval (cisd-security envelope)",
                "--blocking", "true",
                "--enabled", "true",
            )

    org_name = org.rsplit("/", 1)[-1]
    if cross_project:
        steps = [
            f"#  - for -full{'/-ci' if 'ci' in modes else ''} (in '{args.sec_project}'): give '{args.sec_project} Build Service ({org_name})' access to "
            f"project '{app_project}' and 'Read' on the {cfg['repository']} repository",
            f"#  - for -pr (in '{app_project}'): give '{app_project} Build Service ({org_name})' access to project "
            f"'{args.sec_project}' and 'Read' on the {args.sec_repo} repository, and 'Read' on {cfg['repository']}",
            f"#  - in '{app_project}', deny 'Edit build pipeline' on folder \\security to non-security users",
        ]
    else:
        steps = [f"#  - grant 'Read' on {cfg['project']}/{cfg['repository']} to '{app_project} Build Service ({org_name})'"]
    if envelope:
        steps += [
            f"#  - give '{app_project} Build Service ({org_name})' 'Read' on {args.sec_project}/{args.sec_repo} "
            "(the app pipeline loads the envelope from it)",
            f"#  - app team: commit {cfg['stub']} as {args.pipeline_path} in {cfg['repository']}, then create the pipeline:",
            f"#      az pipelines create --name {cfg['name']} --project {shlex.quote(app_project)} --repository "
            f"{shlex.quote(cfg['repository'])} --repository-type tfsgit --branch {cfg['default_branch']} "
            f"--yml-path {args.pipeline_path}",
            "#  - protect its environments / service connections with a Required template check "
            "(scripts/configure_checks.py, docs/required-template-check.md)",
        ]
    print(
        "\n# Remaining manual steps:\n" + "\n".join(steps) + "\n"
        "#  - open each new pipeline once and click 'Permit' for the repository resource\n"
        f"#  - open a test PR to {cfg['default_branch']} and check the 'Security gate' policy runs\n"
        "#  (details: docs/setup-azure-devops.md sections 4-7)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
