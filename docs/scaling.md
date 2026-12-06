# Scaling: adding apps, adding scanners, running many repositories

This page is for the Security team once the system is running and you need to manage more apps or add scanners.

## 1. Add an app

Example: register the app `dev-05`. Its repository on Azure is called `orders-api`, lives in the project `Shop`, contains Terraform code and runs in a container.

Step 1: declare the app in `apps/registry.yaml`.

```yaml
apps:
  - name: dev-05
    repository: orders-api     # leave this out if the repository name equals name
    project: Shop              # leave this out to use the default project (defaults.project)
    extra_tools: [checkov]     # add Checkov because the repository has Terraform
    image:
      required: true           # the app pipeline must publish an image
    settings:
      SEMGREP_RULESETS: [p/python, p/flask]
```

If the team does not have its own pipeline yet, add `pipeline: managed` and `ci_branches`. The Security team then scans every push for them until the team moves to the envelope.

Step 2: generate the files and check them.

```bash
python tasks.py generate   # generates apps/dev-05/security-pr.yml, security-full.yml, app-pipeline.yml
python tasks.py check
```

Step 3 (optional): start gently. Create `policies/repos/dev-05.yaml` with `enforcement: {pr: audit, ci: audit}`. For 1 to 2 weeks the team sees findings without being blocked, which gives them time to clean up old problems.

Step 4: open a PR on cicd-security. It must pass `selftest` and get 2 approvals. Once merged, the registry and policies take effect right away, because they are read from `main`.

Step 5: register it on Azure DevOps.

```bash
python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-05 --pipeline-reviewers <security group>          # preview
python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-05 --pipeline-reviewers <security group> --apply
```

Step 6: the app team saves `apps/dev-05/app-pipeline.yml` as `azure-pipelines.yml`, replaces the build and deploy steps, creates the pipeline and clicks Permit ([for-app-teams.md](for-app-teams.md)).

Step 7: attach the Required template check to the app's environments and service connections ([required-template-check.md](required-template-check.md)). If the project `Shop` is not in `policies/compliance.yaml` yet, add it.

The next day, the compliance audit confirms every step is done, or lists the ones still missing.

> The scripts for registering apps, the audit and the checks follow the `az devops` and REST API documentation but **have not been run against a real organization**. Always run the preview first, then check the result in the UI after the first run.

### New repositories nobody told you about

The compliance audit lists every repository in the projects of `policies/compliance.yaml` that is not in the registry. This error is called `unregistered`, at error level. Register the repository, or add it to `ignore_repos` with a reason.

### Remove an app

1. Remove the app from the registry, then run `python tasks.py generate`.
2. Delete `policies/repos/<app>.yaml`, `policies/exceptions/<app>.yaml` and any files left in `apps/<app>/`. `python tasks.py check` lists them.
3. On Azure DevOps, delete the `sec-<app>-*` pipelines and the branch policies. If the repository still exists, add it to `ignore_repos`.

## 2. Per-app settings

The table shows where to change something for one app, and when the change takes effect.

| To change | Edit | Takes effect |
|---|---|---|
| The list of scanners | `apps/registry.yaml` (`tools` replaces the whole list, `extra_tools` adds to the default list) | Next run |
| Whether an image is required, the image scanners | `apps/registry.yaml`, the `image` block | Next run |
| Scanner settings | `apps/registry.yaml`, the `settings` block | Next run |
| Blocking levels, warning levels, enforce or audit mode | `policies/repos/<app>.yaml` | Next run |
| Exceptions | `policies/exceptions/<app>.yaml` | Next run |
| During an incident: switch to audit or turn a scanner off | `policies/switches.yaml` | Next run |
| Project, repository name, default branch, `pipeline`, `ci_branches`, pool, timeout, schedule of the Security pipelines | `apps/registry.yaml` | After `generate`. If you change the project or `pipeline`, register the app again |

Valid settings are the shared settings plus the ones each scanner declares in `TOOL_SETTINGS`. Any other name is rejected, to catch typos.

| Setting | Default | Meaning |
|---|---|---|
| `DIFF_AWARE` | `true` | For PRs and feature branches, only report findings that are new compared to `main`. Applies to scanners that support it, such as Semgrep |
| `ALLOW_INLINE_SUPPRESSIONS` | `false` | Whether `gitleaks:allow` and `nosemgrep` comments in the code are accepted |
| `SBOM` | `true` | Whether to produce an SBOM |
| `SEMGREP_RULESETS` | `[p/python]` | Semgrep rule sets, for example `p/javascript`, `p/golang`, `p/django` |
| `TRIVY_REQUIRE_MANIFEST` | `true` | Fail if the repository has no library declaration or lock file |
| `TRIVY_IMAGE_SCANNERS` | `vuln,secret` | What Trivy image looks for: vulnerabilities, secrets |
| `TRIVY_CACHE_DIR` | The agent's temporary folder | Where Trivy keeps its vulnerability database |

For an app not written in Python, just change the Semgrep rule sets, for example `SEMGREP_RULESETS: [p/javascript, p/typescript]`. Trivy recognizes files such as `package-lock.json`, `go.mod`, `pom.xml` and `*.csproj` on its own.

## 3. Add a scanner

How to write a scanner plugin is described in full in [tools/README.md](../tools/README.md). The main steps:

1. Run `cp -r tools/_template tools/<tool>`. Fill in `tool.env` (an image with a fixed version, `TOOL_FORMAT=sarif`, `TOOL_TARGET`, `TOOL_SUPPRESSION_FILES`, `TOOL_SETTINGS`) and `run.sh`.
2. Add a `tools.<tool>` entry with `fail_on` and `warn_on` to `policies/security-gates.yaml`.
3. Run `python tasks.py generate` (adds a step for the scanner to `modules/generated/`), then `check` and `test`. Then open a PR.
4. Release a new envelope ([releasing.md](releasing.md)). The scanner's step lives in the template, so an app can only run the new scanner after moving to the new tag.
5. Turn the scanner on through `extra_tools`, only for apps already on the new tag. If you turn it on for an app still on the old tag, its job fails with `unknown tool`.

When a scanner is new, run it gently for a few days: use an `audit` kill switch for it, or only set `warn_on` before moving to `fail_on`.

## 4. Running many repositories

- Parallel jobs: each app pipeline gets 1 to 2 extra security jobs (code scan, image scan), a few minutes each. With many repositories, runs may queue at busy times. Buy more parallel jobs or use your own agent machines.
- Full scan schedule: apps are spread over different minutes (the `H` in `full_scan_cron`) so they do not all run at once.
- Upgrading a scanner: edit `tools/<tool>/tool.env`, open a PR, then release a new version. Try it with one app first. If you see false positives everywhere after the release, use a kill switch instead of removing the scanner.
- Changing a shared policy: the change applies to every app on the next run. If the new policy is stricter, warn the teams first, or roll it out gradually through `policies/repos/<app>.yaml`.
- Statistics: every run saves `metrics.json` (time per scanner, the gate's decision, switches in use, envelope version). The compliance audit collects the result and duration of the security stages in each app's latest run (`compliance-report.json`, the `telemetry` part). Combine the two to follow trends over time.
