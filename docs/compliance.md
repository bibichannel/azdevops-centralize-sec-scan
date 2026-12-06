# Compliance audit

The envelope only protects pipelines that use it. The compliance audit answers the remaining question: is there a pipeline that does not use the envelope, uses it wrongly, or has been changed?

The compliance audit is a pipeline that runs once a day (`pipelines/compliance-audit.yml`, which calls `scripts/compliance_audit.py`). It does not block anything. It reads the real state of Azure DevOps through the REST API and reports what is wrong to the Security team.

## What it checks

Each row below is one kind of check. The "Level" column says how serious it is: `error` fails the audit pipeline, `warning` is a warning, `info` is for your information.

| Check | Applies to | Level | What it finds |
|---|---|---|---|
| `repository` | Every app | error | The repository in the registry does not exist, or the audit cannot read it |
| `pr-gate` | Every app | error | The `sec-<app>-pr` pipeline is missing, Build Validation is missing on the main branch, or the policy was turned off or made optional |
| `full-scan` | Every app | error / warning | The `sec-<app>-full` pipeline is missing, or its latest run failed |
| `ci-scan` | Apps with `pipeline: managed` | error / warning | The `sec-<app>-ci` pipeline is missing, or its latest run failed |
| `pipeline-file` | Apps with `pipeline: envelope` | error | Something is wrong with `/azure-pipelines.yml`: it does not exist, it does not use `templates/envelope.yml@security`, it points `security` to another repository (for example a fake one the team created), it uses an envelope version that is not allowed, it has the wrong `appName`, or it defines its own `stages`/`jobs`/`steps` outside the envelope |
| `pipeline` | Apps with `pipeline: envelope` | error | No pipeline in the project runs that file |
| `expanded-yaml` | Apps with `pipeline: envelope` | error | Checks the YAML after Azure has fully built the pipeline (preview API). Errors when `security_source` or `security_image` is missing, the envelope version is not allowed, a stage does not wait for `security_source`, or a deployment job runs before `security_image` (for example one hidden in another template) |
| `last-run` | Apps with `pipeline: envelope` | error / warning | The latest run on the main branch had no security stage (so it ran from a different YAML file), the security stage failed, or there has been no run for more than `max_days_since_last_run` days |
| `reviewer-policy` | Apps with `pipeline: envelope` | error | There is no required reviewer on `/azure-pipelines.yml` |
| `pipeline-changes` | Apps with `pipeline: envelope` | info | Who changed the pipeline file in the last 30 days |
| `unregistered` | The projects listed in `compliance.yaml` | error | There is a new repository that nobody registered |
| `switches` | Not app-specific | info / warning | Kill switches in effect, and expired switches that were not removed |

The results come in two files:

- `compliance-report.md`: shown in the run summary, for people to read.
- `compliance-report.json`: for machines. It also has statistics: the result and duration of the security stages in each app's latest run.

If there is at least one `error`, the audit pipeline fails. That way the Security team gets notified like for any other failed pipeline.

## Settings: `policies/compliance.yaml`

```yaml
projects: [dev-01, dev-02]                 # every repository in these projects must be registered
ignore_repos: [dev-01/cicd-security]       # repositories that are deliberately not scanned
allowed_envelope_refs: [refs/tags/v2]      # envelope versions apps may use
allowed_envelope_versions: ["2.0.0"]       # accepted values of CICD_ENVELOPE_VERSION
pipeline_path: /azure-pipelines.yml
max_days_since_last_run: 14
```

When you release a new envelope, add the new tag and version to `allowed_envelope_refs` and `allowed_envelope_versions`. When the migration period is over, remove the old ones (see [releasing.md](releasing.md)).

## Setup

1. Create the `cicd-security-compliance` pipeline from `/pipelines/compliance-audit.yml`, in the project that holds cicd-security.
2. Create a read-only PAT for the audit. The pipeline's default token (`System.AccessToken`) is not enough, for two reasons:
   - When *Protect access to repositories in YAML pipelines* is on (the default for new projects), the token only sees repositories that the YAML file itself mentions. The audit then reports `repository ... not found` for every app, even apps in the same project, and cannot find unregistered repositories.
   - When *Limit job authorization scope to current project* is on, the token cannot reach other projects.

   How to do it:
   - Create a PAT with **Code: Read**, **Build: Read & execute** (the preview API uses POST, so execute is needed) and **Project and Team: Read**. Ideally create it from an account used only for this. Give it an expiry date and a reminder to renew it.
   - Open the `cicd-security-compliance` pipeline → **Edit → Variables → New variable**. Name it `COMPLIANCE_PAT`, paste the PAT, and tick **Keep this value secret**. A variable group also works.
   - The YAML already passes this variable as `AZURE_DEVOPS_EXT_PAT`. The script prefers the PAT. Without one, it uses the default token and writes in the log that the results are limited.
3. The account behind the PAT needs **Read** on every audited project. Adding it to each project's Readers group is enough.

You can try it on your own machine (the PAT needs *Code: Read*, *Build: Read*, *Project and Team: Read*):

```bash
AZURE_DEVOPS_EXT_PAT=... python scripts/compliance_audit.py --org https://dev.azure.com/<org> --app dev-01   # one app
AZURE_DEVOPS_EXT_PAT=... python scripts/compliance_audit.py --org https://dev.azure.com/<org>                # every app
```

On Windows PowerShell: `$env:AZURE_DEVOPS_EXT_PAT = "..."; py scripts\compliance_audit.py --org ...`.

> The script uses the documented REST API (api-version 7.1) but **has not been run against a real organization**. The logic is covered by tests against a simulated API (`tests/test_compliance_audit.py`). The first time, run it with `--app` for one app and compare the result with the UI.

## When the audit reports an error

| Error | Usually because | What to do |
|---|---|---|
| `unregistered` | A team just created a new repository | Register it ([scaling.md](scaling.md)), or add it to `ignore_repos` with the reason in the PR |
| `pipeline-file` or `expanded-yaml` | The team changed the pipeline file (the required reviewer should have stopped it), or uses an old envelope version | Contact the team. Look at `pipeline-changes` to see which commit changed it. Check why the reviewer policy did not block it |
| `last-run` "did not run security_source" | Someone ran the pipeline from a different YAML file, for example by changing the YAML path in the UI | Check the *Edit pipeline* permission and the project's Auditing log |
| `reviewer-policy` | A step was missed when the app was registered, or the policy was deleted | Run `onboard_azure.py --apply` again |
| `pr-gate` reports the policy is off or optional | An admin of the app's project changed the policy | Turn the policy back on, then check the Auditing log |
