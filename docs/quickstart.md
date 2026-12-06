# Quick start: set up a test environment with one command

This page lets you see the whole model working on an Azure DevOps organization used for testing, with one command.

The script `scripts/quickstart_azure.py` does all of the following: creates the repositories, pushes the code, creates the tag, creates the pipelines, grants permissions, sets branch policies, opens test pull requests, and runs the pipelines for the first time.

The script runs on macOS, Windows and Ubuntu. You only need Python 3.9 or later and the PyYAML library. You do not need `git` or `az`, because the script does everything through the Azure DevOps REST API and signs in with a PAT.

> Only use a test organization. The script replaces the whole content of the security repository with this repository, and reconfigures it for the apps in the config file.

## 1. Before you start

1. Install Python and PyYAML: `pip install -r scripts/requirements.txt`. On Windows: `py -m pip install --user -r scripts/requirements.txt`.
2. Create a PAT (User settings → Personal access tokens) for the test organization. Give it a short expiry. The simplest choice is **Full access**. If you want the smallest set of permissions, it needs: Code (Read, write & manage), Build (Read & execute), Project and Team (Read, write & manage), Identity (Read), Security (Manage), Environment (Read & manage).
3. Check your agents. A new organization does not have Microsoft's free parallel job yet, meaning there is no machine to run pipelines. If a pipeline says *No hosted parallelism has been purchased or granted*, you have two options. One is to request the free grant at https://aka.ms/azpipelines-parallelism-request, which usually takes 2 to 3 business days. The other is to use a self-hosted agent, a machine of your own.
4. Open `quickstart/azure-demo.yaml` and check it. It already lists your 3 repositories:

```yaml
security_repo: https://trunglk150901@dev.azure.com/trunglk150901/security-centralization/_git/security-centralization
envelope_tag: v2
apps:
  - name: app-01
    repo: https://trunglk150901@dev.azure.com/trunglk150901/commercial-web-app/_git/app-01
    image: true            # this app builds an image, so it also gets the image scan stage and a demo deploy stage
  - name: app-02
    repo: https://trunglk150901@dev.azure.com/trunglk150901/security-centralization/_git/app-02
    image: false
```

If you use a self-hosted agent, declare it in the `agent:` block of the config file (pool `ubuntu`, agent `ubuntu-01`). Remove the block to use Microsoft's machines. The agent machine needs Docker, git, `python3`, `python3-venv` and `shellcheck`, see [self-hosted-agents.md](self-hosted-agents.md). With a self-hosted agent you do not need the free grant from step 3.

## 2. Run it

Run it twice. The first time without `--apply`: the script only reads and prints what it would do. When that looks right, run it again with `--apply` to make the changes.

```bash
# macOS / Ubuntu
export AZURE_DEVOPS_EXT_PAT=<PAT>                      # or leave this out and the script asks for the PAT (input hidden)
python3 scripts/quickstart_azure.py                    # preview
python3 scripts/quickstart_azure.py --apply            # make the changes
```

```powershell
# Windows PowerShell
$env:AZURE_DEVOPS_EXT_PAT = "<PAT>"
py scripts\quickstart_azure.py
py scripts\quickstart_azure.py --apply
```

Running it again is safe. If the script fails halfway, fix the cause and run it again. Whatever already exists is kept (marked `=` in the output), and only the missing parts are created (marked `+`). If you change code in this repository and run it again, the script only pushes the changes and moves the `v2` tag to the new commit.

## 3. What the script does

| Step | Result |
|---|---|
| 1. Project and repositories | Creates the project `commercial-web-app` and the repositories `app-01` and `app-02` if they do not exist |
| 2. Security repository | Pushes this repository to `main` and creates the tag `v2`. The registry and compliance settings are rewritten for `app-01` and `app-02`, and the generated files are regenerated |
| 3. App repositories | Pushes a clean sample app (`examples/quickstart-app`) with an `azure-pipelines.yml` that uses the envelope. `app-01` also gets a Dockerfile, an image build step, `save-image` and a demo deploy stage |
| 4. Pipelines | In the project `commercial-web-app`: `sec-app-01-pr` and the `app-01` pipeline. In the project `security-centralization`: `sec-app-02-pr`, the `sec-*-full` pipelines, `cicd-security-selftest`, `cicd-security-compliance` and the `app-02` pipeline |
| 5. Permissions | Lets each project's build service read the repository in the other project. Pre-authorizes the pipelines to use the repositories, so you do not have to click *Permit* |
| 6. Branch policies | On each app's `main` branch: PRs must pass `sec-<app>-pr`, and every change to `/azure-pipelines.yml` needs your approval |
| 7. Test PRs | Creates a branch `test/security-gate` with deliberately problematic code (the code in `examples/dev-01-smoke` and a fake GitHub token), and opens one PR per app |
| 8. Runs | Runs `app-01`, `app-02`, the `sec-*-full` pipelines and `selftest` |

The end of the output has links to the pipelines and PRs. The script records which projects and repositories it created in `quickstart/.quickstart-state.json`. The clean-up command uses this file to know what it may delete.

## 4. What you should see

| Where | Correct result |
|---|---|
| The test PRs of `app-01` and `app-02` | The *Security gate* check fails because of a secret, a Semgrep ERROR finding, and PyYAML 5.3 with a CRITICAL vulnerability. The Complete button is locked. Do not merge these PRs |
| The `app-01` run on `main` | `Security - source` passes, then `Build and test`, then `Security - image` (Trivy image and SBOM), then `Deploy (demo)` |
| The `app-02` run | `Security - source` passes, then the build, then `Security - image` reports "no image to scan" because this app has no image |
| The `sec-*-full` pipelines | Pass, because the sample code has no problems anywhere in its history |
| `cicd-security-selftest` | Passes |

Some things worth trying:

- Change an app's `azure-pipelines.yml` through a PR. You will see the PR ask for a reviewer.
- Set `condition: always()` on the build stage, then bring problematic code to `main` through a PR. The build stage still does not run.
- Run `cicd-security-compliance`. First, give that pipeline a secret variable called `COMPLIANCE_PAT` holding a read-only PAT. Without it, the check reports `repository ... not found` for every app (see [compliance.md](compliance.md#setup)).
- Attach a Required template check to the environment `app-01-dev`. The environment is created by the first deployment. See [required-template-check.md](required-template-check.md).

## 5. Clean up

As with setup, preview first and then delete:

```bash
python3 scripts/quickstart_azure.py --destroy            # preview: lists what would be deleted
python3 scripts/quickstart_azure.py --destroy --apply    # delete (the script asks you to type the organization name to confirm)
```

These are always deleted:

| What is deleted | How the script recognizes it |
|---|---|
| Test PRs and update PRs | The source branch is `test/security-gate` or `quickstart/update`. The PRs are abandoned |
| Branch policies | The *Security gate* policy pointing to `sec-<app>-pr`, and the required reviewer on `/azure-pipelines.yml` with the script's message |
| Pipelines, with their runs | The exact names the script created. If a pipeline has the same name but points to a different repository, YAML file or folder, the script keeps it and tells you |
| The branches `test/security-gate`, `quickstart/update` and the tag `v2` | |
| Environments `<app>-dev` | Only environments created by the demo pipeline |
| Read access between the two projects | Only removed when the current access is exactly what the script granted. If someone granted more, the script keeps it and tells you |

Projects and repositories are only deleted if the script itself created them (recorded in `quickstart/.quickstart-state.json`). Projects or repositories that existed before are kept, together with the files pushed to them. To delete those too:

```bash
python3 scripts/quickstart_azure.py --destroy --apply --delete-repos       # also delete existing repositories
python3 scripts/quickstart_azure.py --destroy --apply --delete-projects    # also delete existing projects
```

Deleted repositories go to the recycle bin and can be restored for 30 days. Projects can be restored for 28 days (Organization settings → Overview → Recently deleted projects). Running `--destroy` several times is fine; later runs report *Nothing to delete*.

## 6. If something fails

| Message | Cause and fix |
|---|---|
| `HTTP 401` or `not authenticated` | The PAT was created for a different organization, has expired, or lacks a permission |
| `HTTP 403` when creating a project | You need Project Collection Administrator rights. Or create the project yourself first and run again |
| `! granting ... failed`, or a pipeline reports `TF401019: The Git repository ... does not exist or you do not have permissions` | The pipeline in one project cannot read the repository in the other project yet. Grant it by hand: in the project that holds the repository → Project settings → Permissions → **Readers** → Members, add `<project that holds the pipeline> Build Service (<org>)`. If *Limit job authorization scope to current project* is off (Project settings → Pipelines → Settings), add `Project Collection Build Service (<org>)` instead |
| `! authorizing ... failed` | On the pipeline's first run, click **View → Permit** |
| A run is stuck on *No hosted parallelism* | See step 3 in section 1 |
| `Security - image` fails on `main` of app-01 | The base image `python:3.12-slim` just got a CRITICAL vulnerability that has a fix. That is the gate doing its job. Rebuild once the base image is updated, or add a time-limited exception |

> The script uses the documented REST API (api-version 7.1). It is tested against a simulated Azure DevOps (`tests/test_quickstart.py`) and has been run end to end against a real organization with a self-hosted agent. If a step fails, share the full output.
