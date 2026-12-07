# cicd-security: security scanning for Azure DevOps pipelines

The Security team owns this repository. Its purpose is that every application in the company is checked for security problems before it is built and before it is deployed, without each application team having to set up the scanners themselves.

The repository has three parts:

- Pipeline templates. A template adds code scanning and container image scanning to an application's pipeline.
- The gate. It reads the scan results and decides whether the pipeline may continue or must stop.
- Checks. They let the Security team be sure every pipeline uses the templates and nobody quietly removes the scanning.

If words like pipeline, stage, template or gate are new to you, read the [glossary](docs/glossary.md) first.

## How it works

### Who does what

Application teams (app teams for short) still write their own build and deploy steps. The one difference is that their `azure-pipelines.yml` must `extends` a template from this repository, called the envelope. The envelope wraps around the app team's part. It adds one scan before the build and another scan before deployment.

The app team does not need to know which scanners run, and cannot change that. The cicd-security repository decides which scanners run and at what level they block.

### Two kinds of content in cicd-security

![The app pipeline extends the envelope pinned by tag; the envelope loads the registry and policies from main](docs/diagrams/ownership.svg)

When writing their pipeline, an app team only declares one thing: the app name (`appName`). Everything else comes from the cicd-security repository. That content comes in two kinds, and each kind is updated in its own way.

The first kind is the code that does the scanning: templates, modules, scripts and the configuration of each scanner. An app always uses a fixed version of this code, marked by a tag such as `v2`. Think of a tag as a snapshot of the repository at one point in time. When the Security team changes code on the `main` branch, apps on `v2` keep running the old code. An app only gets the change when its team chooses to move to a newer tag, such as `v3`. This way a change by the Security team cannot suddenly break an app's pipeline.

The second kind is the settings: the registry and the policies. The registry is the list of apps under management. The policies say which scanners to use, which severity blocks, which app is excused from which finding (an exception), and whether blocking is temporarily loosened (a kill switch). Settings do not follow the tag. Every time a pipeline runs, it reads the latest version from the `main` branch. For example, when the Security team adds an exception for an app, the app's very next run already ignores that finding, and the app team changes nothing in their repository.

### One pipeline run

![security_source, then the app team's build, then security_image, then the app team's deployment](docs/diagrams/pipeline-run.svg)

A run goes through four steps in order:

1. `security_source` scans the code of the commit being run. It uses three scanners: Gitleaks looks for passwords or tokens committed to the code, Semgrep looks for security bugs in the code, and Trivy looks for libraries with known vulnerabilities.
2. Only if step 1 passes do the app team's build stages run. This holds even if the app team sets their own `condition` or `dependsOn`.
3. If the app team builds a container image and saves it with the `save-image` module, `security_image` scans that exact image file. Before scanning, it checks the sha256 hash to make sure the file was not swapped. It also produces an SBOM, a list of every component in the image.
4. The app team's deploy stages only run when both scans pass.

### Controls outside the pipeline

The envelope only protects pipelines that use it. App teams can edit their own pipeline file, so in theory they could remove the envelope. That is why there are extra controls that live outside the app repository. App teams cannot change them.

![Controls at pull request, pipeline run, deployment, and on a daily and weekly schedule](docs/diagrams/protection-layers.svg)

| Control | What it does | Who manages it |
|---|---|---|
| Envelope (`templates/envelope.yml`) | Blocks build and deployment when the code or the image has security problems | The Security team manages the template. The app team manages the build and deploy stages inside it |
| PR gate `sec-<app>-pr` | Runs for every pull request into the app's main branch. If there are problems, the PR cannot be merged | Security team |
| Required reviewer on `/azure-pipelines.yml` | Every change to the app's pipeline file needs the Security team's approval | Security team, through a branch policy |
| Required template check | Blocks deployment from a pipeline that does not use the envelope | Security team, on environments and service connections |
| Compliance audit | Does not block. Runs every day and reports apps that use the envelope wrongly, repositories nobody registered, and apps still on an old envelope | Security team |
| `sec-<app>-ci` (`pipeline: managed`) | Does not block. Scans every push for apps that do not have their own pipeline yet | Security team |

## Default scanners

| Scanner | What it looks for | When it blocks |
|---|---|---|
| Gitleaks | Passwords and tokens committed to git | Any finding blocks |
| Semgrep | Security bugs in the code (SAST) | `ERROR` blocks. `WARNING` only warns |
| Trivy | Libraries with known vulnerabilities (SCA) | `CRITICAL` blocks. `HIGH` only warns |
| Checkov (optional) | Infrastructure configuration mistakes, for example in Terraform | Only warns |
| Trivy image | Vulnerabilities and secrets in a container image | Blocks on a `CRITICAL` vulnerability that has a fix, or on a secret |
| SBOM (Trivy CycloneDX) | Lists the components of the code and the image | Never blocks. The list is saved with the reports |

## Repository layout

```
cicd-security/
├── templates/
│   ├── envelope.yml               # the template every app pipeline must extend
│   └── security-scan.yml          # template for the Security-owned pipelines (pr / full / ci)
├── modules/                       # pieces of the envelope, shared with security-scan.yml
│   ├── source-scan-job.yml        # code scan job and gate
│   ├── image-scan-job.yml         # image scan job, SBOM and gate
│   ├── vars.yml                   # variables of the security jobs (override anything the app pipeline sets)
│   ├── steps/resolve.yml          # reads the registry and the kill switches at run time
│   ├── steps/gate.yml             # gate, report publishing, sending reports to SecureOne
│   ├── steps/save-image.yml       # used by app teams to save an image as an artifact
│   ├── generated/*-tools.yml      # generated: one step per scanner
│   └── generated/secureone-variables.yml  # generated: SecureOne on or off, and its variable group
├── apps/
│   ├── registry.yaml              # list of apps, what to scan, whether an image is required
│   └── <app>/                     # generated: security-pr/full(/ci).yml, app-pipeline.yml (starter file)
├── policies/
│   ├── security-gates.yaml        # blocking levels per scanner
│   ├── repos/<app>.yaml           # per-app settings
│   ├── exceptions.yaml, exceptions/<app>.yaml   # exceptions, 90 days at most
│   ├── switches.yaml              # kill switches, 30 days at most
│   └── compliance.yaml            # compliance audit settings
├── tools/                         # one folder per scanner (tool.env + run.sh)
├── scripts/
│   ├── resolve_app.py             # picks the scanners and settings for the app at run time, checks the repository
│   ├── prepare-target.sh          # picks the commit to scan, removes the app's ignore files
│   ├── prepare-image-scan.sh      # checks the image file (sha256)
│   ├── run-tool.sh, sbom.sh       # runs one scanner / produces the SBOM
│   ├── security_gate.py           # the gate (with kill switches and metrics.json)
│   ├── secureone_upload.py        # sends the scanner reports to SecureOne
│   ├── generate_pipelines.py      # generates files from the registry (--check to verify)
│   ├── compliance_audit.py        # compliance audit through the REST API
│   ├── onboard_azure.py           # creates pipelines and branch policies with the az CLI
│   ├── configure_checks.py        # attaches the Required template check
│   └── quickstart_azure.py        # sets up a test environment with one command
├── pipelines/                     # selftest, generate, compliance-audit
├── errors/                        # empty on purpose (used for envelope error messages)
├── examples/dev-01-pipeline/      # sample azure-pipelines.yml for app teams
├── examples/dev-01-smoke/         # code with deliberate problems, to try the gate
├── examples/quickstart-app/       # clean sample app used by the quickstart
├── quickstart/azure-demo.yaml     # quickstart settings (organization, repositories)
├── tests/                         # tests, no Docker or network needed
├── VERSION                        # envelope version
└── docs/
```

## Documentation

Read in this order, because later pages build on ideas from earlier ones. Reading times are estimates.

![Reading order: why, try it, app teams, gate rules, production, operations](docs/diagrams/reading-order.svg)

### 0. Glossary

[glossary.md](docs/glossary.md) (about 5 minutes) briefly explains the words used across the docs.

### 1. Why the project is designed this way

This README describes the overall model. [design-decisions.md](docs/design-decisions.md) (about 10 minutes) records the reasons behind each major decision.

### 2. Try it on a test organization

[quickstart.md](docs/quickstart.md) (about 6 minutes) sets up the whole model on a test organization with one command. The script opens a pull request with problematic code, so you can see the gate block the merge. It also runs a clean build, so you can see the pipeline reach the deploy step. If you use your own agent machine, read [self-hosted-agents.md](docs/self-hosted-agents.md) first. If you work on Windows, see [windows.md](docs/windows.md).

### 3. What app teams need to do

[for-app-teams.md](docs/for-app-teams.md) (about 5 minutes) is the page you send to each app team. It explains how to use the envelope, the rules for writing stages, and what to do when the gate reports a problem. [image-scanning.md](docs/image-scanning.md) (about 2 minutes) follows a container image from build to deployment.

### 4. Gate rules

[security-gates.md](docs/security-gates.md) (about 8 minutes) explains when the gate blocks, how to request an exception, how to use a kill switch, and how the project defends against tricks to skip the scan. [tools/README.md](tools/README.md) (about 4 minutes) is for anyone adding a new scanner.

### 5. Production setup

[setup-azure-devops.md](docs/setup-azure-devops.md) (about 8 minutes) walks through the Azure DevOps setup step by step: registering apps, creating pipelines, permissions, branch policies, and protecting the cicd-security repository itself. [required-template-check.md](docs/required-template-check.md) (about 3 minutes) blocks deployments from pipelines that do not use the envelope. [compliance.md](docs/compliance.md) (about 5 minutes) sets up the daily check.

### 6. Operations

[scaling.md](docs/scaling.md) (about 5 minutes) covers adding apps, adding scanners and per-app settings. [releasing.md](docs/releasing.md) (about 3 minutes) explains how to release a new envelope version without breaking running pipelines. [secureone.md](docs/secureone.md) (about 5 minutes) sends every scanner report to SecureOne, so all findings are kept in one place. [troubleshooting.md](docs/troubleshooting.md) lists error messages and how to fix them.

### If you only need one part

| You are | Read |
|---|---|
| A developer on an app team | [for-app-teams.md](docs/for-app-teams.md), and [troubleshooting.md](docs/troubleshooting.md) when a pipeline fails |
| Evaluating the project | This README, then [quickstart.md](docs/quickstart.md) |
| Rolling it out for the whole company | Sections 0 to 6 in order |
| Reviewing the architecture | This README, [design-decisions.md](docs/design-decisions.md), and the bypass table in [security-gates.md](docs/security-gates.md) |

Other reference pages: [policies/repos/README.md](policies/repos/README.md) (per-app settings), [policies/exceptions/README.md](policies/exceptions/README.md) (per-app exceptions), [examples/dev-01-smoke/README.md](examples/dev-01-smoke/README.md) (sample code with problems), [docs/diagrams/README.md](docs/diagrams/README.md) (editing the diagrams).

## Quick start

To try it, run `python scripts/quickstart_azure.py --apply`. This sets up everything on a test organization and only needs a PAT. Details are in [docs/quickstart.md](docs/quickstart.md).

For a real rollout, follow these steps:

1. Open `apps/registry.yaml`. Set `security.project` to the project that holds the cicd-security repository, and list the apps under `apps`. Then run `python tasks.py generate && python tasks.py check`.
2. Push the repository to Azure Repos with the name `cicd-security` and `main` as the default branch. Create the tag `v2` (see [releasing.md](docs/releasing.md)).
3. Register each app on Azure DevOps with `python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-01 --pipeline-reviewers <security group email>`. This only prints what would change. Add `--apply` to make the changes.
4. Send `apps/<app>/app-pipeline.yml` to the app team. They save it as `azure-pipelines.yml` at the root of their repository and replace the sample build and deploy steps with their own.
5. Attach the Required template check to environments and service connections with `python scripts/configure_checks.py ...` ([guide](docs/required-template-check.md)).
6. Create two pipelines: one from `pipelines/compliance-audit.yml` (runs daily) and one from `pipelines/selftest.yml` (checks every PR into this repository).

## Development

No `make` needed. You need Python 3.9 or later and the PyYAML library (`pip install -r scripts/requirements.txt`). On Windows, use `py` instead of `python` ([docs/windows.md](docs/windows.md)).

```bash
python tasks.py generate   # run after changing apps/registry.yaml or adding a scanner
python tasks.py check      # checks the registry, policies, exceptions, kill switches and generated files
python tasks.py test       # runs the tests (tests that need bash skip themselves on Windows)
python tasks.py lint       # runs shellcheck (skipped if it is not installed)
```

## Design principles

- App teams build, the Security team scans. An app pipeline only declares `appName`. Everything else (scanners, settings, blocking levels, exceptions, kill switches) is read from this repository at run time. The system also checks that `appName` matches the repository being run. This stops an app from using another app's name to get looser rules.
- When in doubt, block (fail closed). The gate fails when a scanner breaks, when a report is missing or broken, when a scanner has no policy, or when an app is not registered. A kill switch cannot turn this off.
- Scan exactly what will be merged or deployed. For a PR, the system scans the temporary commit Azure creates when it test-merges the PR (`refs/pull/<id>/merge`), which is exactly the code `main` will have after the merge. For an image, it scans the exact image file the build saved, with a sha256 check. The deployment should reuse that same file.
- The app repository cannot turn scanning off. Scanner ignore files in the app repository are removed before the scan. Comments such as `nosemgrep` are ignored. Environment variables the app pipeline sets are overwritten. Exceptions and kill switches can only be declared in this repository, with an approver and an expiry date.
- The envelope cannot stop someone who deliberately wants to break it and has admin rights. Other controls cover that case: the Security team's PR gate, the required reviewer on the pipeline file, the Required template check, and the daily compliance audit.
- Every version is fixed. Apps use the envelope by tag. Each scanner uses a fixed image version. The gate rejects images tagged `:latest`, because that tag can point to a different version at any time.
