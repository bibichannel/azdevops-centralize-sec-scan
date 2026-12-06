# Quick start: set up a test environment with one command

`scripts/quickstart_azure.py` sets up the whole model on an Azure DevOps organization for testing: repos, code, tags, pipelines, permissions, branch policies, test PRs, and the first runs. The script runs on **macOS, Windows and Ubuntu** and needs only **Python ≥ 3.9 + PyYAML**. No `git` or `az` needed: everything goes through the REST API with a PAT.

> Intended for a **test organization**. The content of the security repo is replaced with this repo, reconfigured for the apps in the config file.

## 1. Prerequisites

1. Python + PyYAML: `pip install -r scripts/requirements.txt` (Windows: `py -m pip install --user -r scripts/requirements.txt`).
2. Create a **PAT** (User settings → Personal access tokens) for the test organization, with a short expiry. The simplest is **Full access**. The minimum is: Code (Read, write & manage), Build (Read & execute), Project and Team (Read, write & manage), Identity (Read), Security (Manage), Environment (Read & manage).
3. **Microsoft-hosted agents:** a newly created organization has no free parallel jobs. If a pipeline reports *No hosted parallelism has been purchased or granted*, submit the free grant request form (https://aka.ms/azpipelines-parallelism-request, usually 2–3 business days) or use a self-hosted agent.
4. Check `quickstart/azure-demo.yaml`. It is already filled in with your 3 repos:

```yaml
security_repo: https://trunglk150901@dev.azure.com/trunglk150901/security-centralization/_git/security-centralization
envelope_tag: v2
apps:
  - name: app-01
    repo: https://trunglk150901@dev.azure.com/trunglk150901/commercial-web-app/_git/app-01
    image: true            # builds an image → image stage + demo deploy
  - name: app-02
    repo: https://trunglk150901@dev.azure.com/trunglk150901/security-centralization/_git/app-02
    image: false
```

**Self-hosted agent:** the `agent:` block in the config file (pool `ubuntu`, agent `ubuntu-01`). Remove the block to use Microsoft-hosted agents. The agent needs Docker, git, `python3` + `python3-venv` and `shellcheck`: see [self-hosted-agents.md](self-hosted-agents.md). With a self-hosted agent you do not need the free grant from step 1.3.

## 2. Run

```bash
# macOS / Ubuntu
export AZURE_DEVOPS_EXT_PAT=<PAT>                      # or let the script prompt for it (hidden input)
python3 scripts/quickstart_azure.py                    # PREVIEW: read-only, prints what it would do
python3 scripts/quickstart_azure.py --apply            # apply
```

```powershell
# Windows PowerShell
$env:AZURE_DEVOPS_EXT_PAT = "<PAT>"
py scripts\quickstart_azure.py
py scripts\quickstart_azure.py --apply
```

The script is **idempotent**: if it fails halfway, fix the problem and run it again; what already exists is kept (`=`) and only what is missing is created (`+`). Changing code in this repo and running it again likewise pushes only the changes and moves the `v2` tag to the new commit.

## 3. What the script does

| Step | Result |
|---|---|
| 1. Projects, repos | Creates `commercial-web-app`, `app-01`, `app-02`… if they do not exist |
| 2. Security repo | Pushes this repo to `main` (registry and compliance rewritten for `app-01`, `app-02`; generated files regenerated), tag `v2` |
| 3. App repos | Pushes a clean sample app (`examples/quickstart-app`) + an `azure-pipelines.yml` that extends the envelope. `app-01` has a Dockerfile, builds an image, uses `save-image` and has a demo deploy stage |
| 4. Pipelines | `sec-app-01-pr` (project `commercial-web-app`), `sec-app-02-pr`, `sec-*-full`, `cicd-security-selftest`, `cicd-security-compliance` (project `security-centralization`), pipelines `app-01`, `app-02` |
| 5. Permissions | Each project's build service gets **Read** on the other project's repo (cross-project); pipelines are authorized to use the repos, so there is no need to click *Permit* |
| 6. Branch policies | `main` of each app: Build Validation **Required** `sec-<app>-pr` + a required reviewer (you) on `/azure-pipelines.yml` |
| 7. Test PRs | Branch `test/security-gate` contains intentionally vulnerable code (`examples/dev-01-smoke` + a **fake** GitHub token), one PR per app |
| 8. Runs | Queues `app-01`, `app-02`, `sec-*-full`, `selftest` |

The output ends with links to the pipelines and PRs. Projects/repos the script **creates** are recorded in `quickstart/.quickstart-state.json` so the cleanup command knows what it may delete.

## 4. Expected results

| Where | Expected |
|---|---|
| Test PRs of `app-01`, `app-02` | The *Security gate* policy **fails** (secret, Semgrep ERROR, PyYAML 5.3 CRITICAL) and the Complete button is locked. **Do not merge.** |
| Run of `app-01` on `main` | `Security - source` passes → `Build and test` → `Security - image` (Trivy image + SBOM) → `Deploy (demo)` |
| Run of `app-02` | `Security - source` passes → build → `Security - image`: "no image to scan" |
| `sec-*-full` | Passes (clean code, whole history scanned) |
| `cicd-security-selftest` | Passes |

More things to try:
- Change an app's `azure-pipelines.yml` through a PR: the required reviewer appears.
- Set `condition: always()` on the build stage, then push vulnerable code to `main` through a PR: the build still does not run.
- Run `cicd-security-compliance` after creating the secret variable `COMPLIANCE_PAT` (a read-only PAT) for that pipeline. Without it, the audit runs with the job token and reports `repository ... not found` for every app ([compliance.md](compliance.md#setup)).
- The Required template check on the environment `app-01-dev` (created by the first deployment): [required-template-check.md](required-template-check.md).

## 5. Cleanup

```bash
python3 scripts/quickstart_azure.py --destroy            # PREVIEW: lists what would be deleted
python3 scripts/quickstart_azure.py --destroy --apply    # delete (asks you to retype the organization name to confirm)
```

| Always deleted | How it is identified |
|---|---|
| Test PRs and update PRs | Source branches `test/security-gate`, `quickstart/update` (abandoned) |
| Branch policies | *Security gate* pointing to `sec-<app>-pr`, required reviewer on `/azure-pipelines.yml` with the script's message |
| Pipelines (with their runs) | Exactly the names the script created. A pipeline with the same name but a different repo / YAML file / folder is **kept** and reported |
| Branches `test/security-gate`, `quickstart/update`, tag `v2` | |
| Environments `<app>-dev` | Only environments created by the demo pipeline |
| Cross-project permissions | Deleted only when the permissions are exactly what the script granted; if someone granted more, they are kept and reported |

**Projects and repos** are deleted only if **the script created them** (recorded in `quickstart/.quickstart-state.json`). Projects/repos that existed before the script ran are kept, together with the files it pushed. To delete them as well:

```bash
python3 scripts/quickstart_azure.py --destroy --apply --delete-repos       # also delete pre-existing repos
python3 scripts/quickstart_azure.py --destroy --apply --delete-projects    # also delete pre-existing projects
```

Deleted repos go to the recycle bin (recoverable for 30 days); projects are recoverable for 28 days (Organization settings → Overview → Recently deleted projects). Running `--destroy` several times is fine: later runs report *Nothing to delete*.

## 6. Troubleshooting

| Message | What to do |
|---|---|
| `HTTP 401` / `not authenticated` | The PAT is for the wrong organization, expired, or missing a scope |
| `HTTP 403` when creating a project | You need to be a Project Collection Administrator, or create the project yourself and run again |
| `! granting ... failed`, or a pipeline reports `TF401019: The Git repository ... does not exist or you do not have permissions` | The identity running the job cannot see the other project yet. Grant it manually: in the project **that holds the repo** → Project settings → Permissions → **Readers** → Members → add `<project that holds the pipeline> Build Service (<org>)`. If *Limit job authorization scope to current project* is **off** (Project settings → Pipelines → Settings), the identity is `Project Collection Build Service (<org>)` |
| `! authorizing ... failed` | Click **View → Permit** on the pipeline's first run |
| A run is stuck on *No hosted parallelism* | See step 1.3 |
| `Security - image` fails on `main` of app-01 | The base image `python:3.12-slim` just got a CRITICAL CVE that has a fix. That is the gate working as intended; rebuild once the image is updated, or add a time-boxed exception |

> The script follows the documented REST API (api-version 7.1). It is tested against a simulated Azure DevOps (`tests/test_quickstart.py`) and has been run end to end against a real organization with a self-hosted agent. If a step fails, share the full output.
