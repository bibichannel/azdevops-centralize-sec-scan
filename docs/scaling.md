# Scaling: adding apps, adding tools, operating many repos

## 1. Add an app

Example: onboard `dev-05`, an Azure repo named `orders-api` in the project `Shop`, with Terraform, running as a container.

**Step 1 — `apps/registry.yaml`:**

```yaml
apps:
  - name: dev-05
    repository: orders-api     # omit if the repo name == name
    project: Shop              # omit if using defaults.project
    extra_tools: [checkov]
    image:
      required: true           # the app pipeline must publish an image
    settings:
      SEMGREP_RULESETS: [p/python, p/flask]
```

The team does not have its own pipeline yet? Add `pipeline: managed` (and `ci_branches`): Security runs the push scans for them until they move to the envelope.

**Step 2 — generate files and check:**

```bash
python tasks.py generate   # apps/dev-05/security-pr.yml, security-full.yml, app-pipeline.yml
python tasks.py check
```

**Step 3 — (optional) soft rollout:** `policies/repos/dev-05.yaml` with `enforcement: {pr: audit, ci: audit}` for 1–2 weeks so the team can clear its backlog.

**Step 4 — PR into cisd-security** → `selftest` → 2 reviewers → merge. The registry and policies take effect immediately (read from `main`).

**Step 5 — onboard on Azure DevOps:**

```bash
python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-05 --pipeline-reviewers <security group>          # preview
python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-05 --pipeline-reviewers <security group> --apply
```

**Step 6 — the app team** commits `apps/dev-05/app-pipeline.yml` as `azure-pipelines.yml`, replaces the build/deploy part, creates the pipeline and clicks Permit ([for-app-teams.md](for-app-teams.md)).

**Step 7 —** the Required template check on the app's environments / service connections ([required-template-check.md](required-template-check.md)); add the project `Shop` to `policies/compliance.yaml` if it is not there yet.

The next day's compliance audit confirms every step, or lists the missing ones.

> The onboarding / audit / checks scripts follow the `az devops` and REST API documentation but **have not been run against a real organization**. Always run the preview mode first, then double-check in the UI after the first run.

### New repos nobody told you about

The compliance audit lists every repo in the projects of `policies/compliance.yaml` that is not in the registry (`unregistered`, error level). Onboard it, or add it to `ignore_repos` with a reason.

### Removing an app

1. Delete its entry from the registry, run `python tasks.py generate`.
2. Delete `policies/repos/<app>.yaml`, `policies/exceptions/<app>.yaml` and the orphaned files in `apps/<app>/` (`python tasks.py check` lists them).
3. On Azure: delete the `sec-<app>-*` pipelines and the branch policies. If the repo still exists, add it to `ignore_repos`.

## 2. Per-app configuration

| To vary per app | Where | Takes effect |
|---|---|---|
| Tool list | `apps/registry.yaml` (`tools` replaces, `extra_tools` adds) | Next run |
| Image required, image tools | `apps/registry.yaml` → `image` | Next run |
| Scanner settings | `apps/registry.yaml` → `settings` | Next run |
| Fail/warn thresholds, enforce/audit | `policies/repos/<app>.yaml` | Next run |
| Exceptions | `policies/exceptions/<app>.yaml` | Next run |
| Incident: downgrade to audit / turn off a tool | `policies/switches.yaml` | Next run |
| Project, repo name, default branch, `pipeline`, `ci_branches`, pool / timeout / schedule of the security pipelines | `apps/registry.yaml` | After `generate` + re-onboarding (if the project / pipeline changes) |

Valid settings = common settings + the plugins' `TOOL_SETTINGS`. Any other key is rejected by the generator (catches typos).

| Key | Default | Meaning |
|---|---|---|
| `DIFF_AWARE` | `true` | PRs and feature branches report only new issues (tools that support diff-aware scanning, such as Semgrep) |
| `ALLOW_INLINE_SUPPRESSIONS` | `false` | Whether `gitleaks:allow` / `nosemgrep` are honoured |
| `SBOM` | `true` | Generate a CycloneDX SBOM |
| `SEMGREP_RULESETS` | `[p/python]` | Rulesets, e.g. `p/javascript`, `p/golang`, `p/django` |
| `TRIVY_REQUIRE_MANIFEST` | `true` | Fail if the repo has no manifest/lock file |
| `TRIVY_IMAGE_SCANNERS` | `vuln,secret` | Scanners used by trivy-image |
| `TRIVY_CACHE_DIR` | the agent's temp directory | Trivy DB cache |

Non-Python apps only need different settings (`SEMGREP_RULESETS: [p/javascript, p/typescript]`); Trivy detects `package-lock.json`, `go.mod`, `pom.xml`, `*.csproj`, … on its own.

## 3. Add a security tool

Full contract: [tools/README.md](../tools/README.md).

1. `cp -r tools/_template tools/<tool>`, fill in `tool.env` (pinned image, `TOOL_FORMAT=sarif`, `TOOL_TARGET`, `TOOL_SUPPRESSION_FILES`, `TOOL_SETTINGS`) and `run.sh`.
2. Add `tools.<tool>` (`fail_on` / `warn_on`) to `policies/security-gates.yaml`.
3. `python tasks.py generate` (adds the step to `modules/generated/`), `check`, `test` → PR.
4. Release a new envelope ([releasing.md](releasing.md)): the tool's step lives in the template, so apps can run the new tool only after moving to the new tag.
5. Enable the tool through `extra_tools` for apps **already on the new tag**. Enabling it for an app still on the old tag makes its job fail with `unknown tool` (fail closed).

Roll out a new tool with an `audit` switch for that tool for a few days, or with `warn_on` first before moving to `fail_on`.

## 4. Operating many repos

- **Parallel jobs:** each app pipeline adds 1–2 security jobs (source, image) of a few minutes each. With N repos, peak hours may queue. Buy more parallel jobs or use a self-hosted pool.
- **Full scan schedules** are spread across minutes (`H` in `full_scan_cron`).
- **Upgrading a tool:** edit `tools/<tool>/tool.env` → PR → new release. Try it with one app first; if there are mass false positives after the release, use a kill switch instead of removing the tool.
- **Changes to the shared policy** apply to every app on the next run. For stricter changes, warn the teams in advance or roll out through `policies/repos/<app>.yaml`.
- **Telemetry:** every run publishes `metrics.json` (per-tool duration, decision, switches, envelope version); the compliance audit aggregates the result and duration of the security stages from each app's latest run (`compliance-report.json → telemetry`). Combine these two sources to track trends.
