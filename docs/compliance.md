# Compliance audit

The envelope protects the pipelines that **use** it. The compliance audit answers the remaining question: *is any pipeline not using it, using it wrongly, or modified?* It runs daily (`pipelines/compliance-audit.yml`, script `scripts/compliance_audit.py`) and reads the real state of Azure DevOps through the REST API.

## What it checks

| Check | Applies to | Level | Detects |
|---|---|---|---|
| `repository` | every app | error | A repo in the registry does not exist or the audit cannot read it |
| `pr-gate` | every app | error | `sec-<app>-pr` is missing, Build Validation on the default branch is missing, or the policy is disabled / switched to Optional |
| `full-scan` | every app | error / warning | `sec-<app>-full` is missing; its latest run failed |
| `ci-scan` | `pipeline: managed` | error / warning | `sec-<app>-ci` is missing; its latest run failed |
| `pipeline-file` | `pipeline: envelope` | error | `/azure-pipelines.yml` is missing, does not extend `templates/envelope.yml@security`, the `security` alias points to another repo (e.g. a fake repo created by the team), the `ref` is not in the list of allowed releases, `appName` is wrong, or `stages`/`jobs`/`steps` are defined outside the envelope |
| `pipeline` | `pipeline: envelope` | error | No pipeline in the project runs that file |
| `expanded-yaml` | `pipeline: envelope` | error | The YAML **after expansion** (preview API) lacks `security_source` / `security_image`, the envelope version is not allowed, a stage does not depend on `security_source`, or a `deployment` job runs before `security_image` (e.g. hidden in a job template) |
| `last-run` | `pipeline: envelope` | error / warning | The latest run on the default branch has no security stages (ran with a different YAML), a security stage failed, or there has been no run for more than `max_days_since_last_run` days |
| `reviewer-policy` | `pipeline: envelope` | error | No required reviewer (blocking) on `/azure-pipelines.yml` |
| `pipeline-changes` | `pipeline: envelope` | info | Who changed the pipeline file in the last 30 days |
| `unregistered` | projects in `compliance.yaml` | error | New repos that have not been onboarded |
| `switches` | — | info / warning | Kill switches in effect; expired switches not yet removed |

Output: `compliance-report.md` (run summary) and `compliance-report.json` (machine-readable, with telemetry: result and duration of the security stages in each app's latest run). The run **fails** when there is at least one `error`, so the Security team is notified like for any other failed pipeline.

## Configuration: `policies/compliance.yaml`

```yaml
projects: [dev-01, dev-02]                 # every repo in these projects must be registered
ignore_repos: [dev-01/cisd-security]       # repos intentionally not scanned
allowed_envelope_refs: [refs/tags/v2]      # releases apps may pin
allowed_envelope_versions: ["2.0.0"]       # CISD_ENVELOPE_VERSION accepted in the expanded YAML
pipeline_path: /azure-pipelines.yml
max_days_since_last_run: 14
```

When you release a new envelope, add the new ref/version to both lists; when the transition period ends, remove the old ones (see [releasing.md](releasing.md)).

## Setup

1. Create the pipeline `cisd-security-compliance` from `/pipelines/compliance-audit.yml` in the cisd-security project.
2. **Give the audit a read-only PAT.** The job's default token (`System.AccessToken`) is **not enough**:
   - When *Protect access to repositories in YAML pipelines* is on (the default for new projects), the token only sees the repos the YAML itself references. The audit then reports `repository ... not found` for every app, even apps in the same project, and cannot detect unregistered repos.
   - When *Limit job authorization scope to current project* is on, the token cannot reach other projects.

   Do the following:
   - Create a PAT (ideally for a **service account** used only for this) with the scopes **Code: Read**, **Build: Read & execute** (the preview API is a POST) and **Project and Team: Read**. Set an expiry and a renewal reminder.
   - Pipeline `cisd-security-compliance` → **Edit → Variables → New variable**: name `COMPLIANCE_PAT`, paste the PAT, tick **Keep this value secret**. A variable group works too.
   - The YAML maps it to `AZURE_DEVOPS_EXT_PAT`. The script prefers the PAT, falls back to the job token only when there is no PAT, and then states in the log that the results are limited.
3. The service account needs **Read** on the audited projects (adding it to each project's Readers group is enough).

Run it locally (the PAT needs the scopes *Code: Read*, *Build: Read*, *Project and Team: Read*):

```bash
AZURE_DEVOPS_EXT_PAT=... python scripts/compliance_audit.py --org https://dev.azure.com/<org> --app dev-01
AZURE_DEVOPS_EXT_PAT=... python scripts/compliance_audit.py --org https://dev.azure.com/<org>      # everything
```

In Windows PowerShell: `$env:AZURE_DEVOPS_EXT_PAT = "..."; py scripts\compliance_audit.py --org ...`.

> The script uses documented REST APIs (api-version 7.1) but **has not been run against a real organization**. The logic is covered by tests against a simulated API (`tests/test_compliance_audit.py`). The first time, run it with `--app` for one app and compare the results with the UI.

## When the audit reports errors

| Error | Usually means | What to do |
|---|---|---|
| `unregistered` | A team created a new repo | Onboard it ([scaling.md](scaling.md)) or add it to `ignore_repos` with the reason in the PR |
| `pipeline-file` / `expanded-yaml` | The team changed the pipeline (the required reviewer should have blocked it) or pinned an old ref | Contact the team, check `pipeline-changes` for the commit; find out why the reviewer policy did not block it |
| `last-run` "did not run security_source" | Someone ran the pipeline with a different YAML (e.g. changed the YAML path in the UI) | Check the *Edit pipeline* permission and the project's Auditing log |
| `reviewer-policy` | A step was missed during onboarding, or the policy was deleted | Re-run `onboard_azure.py --apply` |
| `pr-gate` Optional/disabled | A project admin of the app changed the policy | Re-enable it, check the Auditing log |
