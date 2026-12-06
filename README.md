# cicd-security: security scanning for Azure DevOps pipelines

The Security team owns this repository. It contains the pipeline templates that scan application code and container images, the gate that decides whether a run may continue, and the checks that confirm every application pipeline uses them.

Application teams keep their own build and deployment. Their `azure-pipelines.yml` extends the envelope template from this repo, and the envelope adds security stages before and after the team's stages. This repo decides at run time which tools run and how strict the gate is, so the team's pipeline file cannot change either.

## How it works

### Repositories

![The app pipeline extends the envelope pinned by tag; the envelope loads the registry and policies from main](docs/diagrams/ownership.svg)

An application pipeline passes one value, `appName`. Everything else comes from cicd-security, in two parts that are versioned differently:

- Templates, modules, scripts and scanner definitions are pinned by tag (for example `v2`). A change on `main` reaches an app only after the app moves to a newer tag.
- The registry and policies (tools, thresholds, exceptions, kill switches) are read from `main` on every run. A new exception or kill switch applies on the next run, with no change in the app repo.

### A pipeline run

![security_source, then the app team's build, then security_image, then the app team's deployment](docs/diagrams/pipeline-run.svg)

`security_source` scans the commit with Gitleaks, Semgrep and Trivy. The team's build stages start only if it passes, whatever `condition` or `dependsOn` the team sets. When the build publishes an image with `save-image`, `security_image` scans that file (after checking its sha256) and generates an SBOM. Deployment stages wait for both security stages.

### Controls outside the pipeline

The envelope protects only the pipelines that use it, and an app team can edit its own pipeline file. Security owns the controls in this section, and app repos cannot change them.

![Controls at pull request, pipeline run, deployment, and on a daily and weekly schedule](docs/diagrams/protection-layers.svg)

| Control | What it blocks | Who owns the YAML |
|---|---|---|
| Envelope (`templates/envelope.yml`) | Build and deployment when the code or image has security findings | Security (template), app team (build and deploy stages) |
| `sec-<app>-pr` + Build Validation | Merging into the default branch | Security |
| Required reviewer on `/azure-pipelines.yml` | Pipeline changes without Security approval | Security (branch policy) |
| Required template check | Deployment from a pipeline that does not extend the envelope | Security (check on the resource) |
| Compliance audit | Nothing directly; it reports drift, repos not yet onboarded and old envelope versions | Security |
| `sec-<app>-ci` (`pipeline: managed`) | Nothing directly; it scans pushes for apps that have no pipeline of their own yet | Security |

## Default tools

| Tool | Purpose | Default gate |
|---|---|---|
| Gitleaks | Secrets in git history | Any secret fails |
| Semgrep | SAST | `ERROR` fails, `WARNING` warns |
| Trivy | Dependencies (SCA) | `CRITICAL` fails, `HIGH` warns |
| Checkov (optional) | IaC misconfiguration, through the SARIF plugin | Warnings only |
| Trivy image | CVEs and secrets in the container image | `CRITICAL` with a fix available, or a secret, fails |
| SBOM (Trivy CycloneDX) | Component list for the repo and the image | Not gated, published with the reports |

## Directory layout

```
cicd-security/
├── templates/
│   ├── envelope.yml               # template every app pipeline must extend
│   └── security-scan.yml          # template for the Security-owned pipelines (pr / full / ci)
├── modules/                       # parts of the envelope, shared with security-scan.yml
│   ├── source-scan-job.yml        # source scan and gate job
│   ├── image-scan-job.yml         # image scan, SBOM and gate job
│   ├── vars.yml                   # security job variables (clears injected env)
│   ├── steps/resolve.yml          # reads the registry and switches at run time
│   ├── steps/gate.yml             # gate and report publishing
│   ├── steps/save-image.yml       # used by app teams: saves the image as an artifact
│   └── generated/*-tools.yml      # generated: one step per scanner
├── apps/
│   ├── registry.yaml              # the list of apps, what to scan, whether an image is required
│   └── <app>/                     # generated: security-pr/full(/ci).yml, app-pipeline.yml (starter)
├── policies/
│   ├── security-gates.yaml        # thresholds per tool
│   ├── repos/<app>.yaml           # per-app overrides
│   ├── exceptions.yaml, exceptions/<app>.yaml   # exceptions, 90 days at most
│   ├── switches.yaml              # kill switches, 30 days at most
│   └── compliance.yaml            # compliance audit settings
├── tools/                         # scanner plugins (tool.env + run.sh)
├── scripts/
│   ├── resolve_app.py             # works out the app's tools and settings at run time, checks the repo identity
│   ├── prepare-target.sh          # commit to scan, commit range, suppression files removed
│   ├── prepare-image-scan.sh      # checks the image artifact (sha256)
│   ├── run-tool.sh, sbom.sh       # runs a plugin / generates the SBOM
│   ├── security_gate.py           # the gate (also switches and metrics.json)
│   ├── generate_pipelines.py      # registry to generated files (--check to verify)
│   ├── compliance_audit.py        # compliance checks through the REST API
│   ├── onboard_azure.py           # creates pipelines and branch policies with the az CLI
│   ├── configure_checks.py        # adds the Required template check
│   └── quickstart_azure.py        # builds a test environment with one command (REST API, no git or az)
├── pipelines/                     # selftest, generate, compliance-audit
├── errors/                        # empty on purpose (envelope error messages)
├── examples/dev-01-pipeline/      # sample azure-pipelines.yml for app teams
├── examples/dev-01-smoke/         # deliberately vulnerable code for testing the gate
├── examples/quickstart-app/       # clean sample app used by the quickstart
├── quickstart/azure-demo.yaml     # quickstart settings (organization, repos)
├── tests/                         # unit and integration tests (no Docker or network needed)
├── VERSION                        # envelope version
└── docs/
```

## Documentation

Read the documents in this order; later ones use terms that earlier ones introduce. Reading times are rough estimates.

![Reading order: why, try it, app teams, gate rules, production, operations](docs/diagrams/reading-order.svg)

### 1. Why the project exists

This README describes the model. [design-decisions.md](docs/design-decisions.md) (about 10 minutes) records the reasons behind it. ADR-5 explains why the envelope replaced Security-owned pipelines for each app, ADR-6 why configuration comes from `main` while code follows a tag, ADR-1 why all scanners run in one job, and ADR-7 why kill switches exist.

### 2. Try it on a test organization

[quickstart.md](docs/quickstart.md) (about 6 minutes) sets up the whole model on a test organization with one command. It creates a pull request with deliberately vulnerable code, so you can see the gate block a merge and a clean run reach deployment. Read [self-hosted-agents.md](docs/self-hosted-agents.md) first if you run your own agent, and [windows.md](docs/windows.md) if you work on Windows without `make`.

### 3. What app teams do

[for-app-teams.md](docs/for-app-teams.md) (about 5 minutes) is the guide to send to each app team. It covers extending the envelope, the rules their stages must follow and what to do when the gate fails. [image-scanning.md](docs/image-scanning.md) (about 2 minutes) follows an image from `docker build` to the scanned artifact that gets deployed.

### 4. Gate rules

[security-gates.md](docs/security-gates.md) (about 8 minutes) covers severities and thresholds, audit and enforce modes, what each scan mode covers, exceptions, kill switches and how each known bypass attempt is handled. [tools/README.md](tools/README.md) (about 4 minutes) describes the plugin contract, for when you add a scanner.

### 5. Production setup

[setup-azure-devops.md](docs/setup-azure-devops.md) (about 8 minutes) goes through the registry, the Security-owned pipelines, permissions, branch policies, protecting this repo and apps that live in other projects. [required-template-check.md](docs/required-template-check.md) (about 3 minutes) blocks deployments from pipelines that do not use the envelope. [compliance.md](docs/compliance.md) (about 5 minutes) sets up the daily audit that reports drift and unregistered repos.

### 6. Operations

[scaling.md](docs/scaling.md) (about 5 minutes) covers onboarding more apps, adding tools and per-app settings. [releasing.md](docs/releasing.md) (about 3 minutes) explains how to publish a new envelope version without breaking existing pipelines. [troubleshooting.md](docs/troubleshooting.md) lists error messages and their fixes.

### If you only need part of it

| You are | Read |
|---|---|
| A developer on an app team | [for-app-teams.md](docs/for-app-teams.md), and [troubleshooting.md](docs/troubleshooting.md) when a run fails |
| Evaluating the project on a test organization | This README, then [quickstart.md](docs/quickstart.md) |
| Rolling it out for your organization | Sections 1 to 6 in order |
| Reviewing the architecture | This README, [design-decisions.md](docs/design-decisions.md) and the bypass table in [security-gates.md](docs/security-gates.md) |

Other reference pages: [policies/repos/README.md](policies/repos/README.md) (per-app overrides), [policies/exceptions/README.md](policies/exceptions/README.md) (per-app exceptions), [examples/dev-01-smoke/README.md](examples/dev-01-smoke/README.md) (smoke test), [docs/diagrams/README.md](docs/diagrams/README.md) (editing the diagrams).

## Quick start

To try it, run `python scripts/quickstart_azure.py --apply`. It sets everything up on a test organization using only a PAT ([docs/quickstart.md](docs/quickstart.md)). For a production rollout:

1. Edit `security.project` and the `apps` list in `apps/registry.yaml`, then run `python tasks.py generate && python tasks.py check`.
2. Push to Azure Repos as `cicd-security` with `main` as the default branch, and create the tag `v2` (see [releasing.md](docs/releasing.md)).
3. Onboard each app with `python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-01 --pipeline-reviewers <security group email>`. This only shows what would change; add `--apply` to make the changes.
4. The app team commits `apps/<app>/app-pipeline.yml` as `azure-pipelines.yml` at the root of its repo and replaces the build and deploy stages.
5. Add the Required template check to environments and service connections with `python scripts/configure_checks.py ...` ([guide](docs/required-template-check.md)).
6. Create pipelines from `pipelines/compliance-audit.yml` (daily) and `pipelines/selftest.yml` (Build Validation for this repo).

## Development

`make` is not needed. You need Python 3.9 or later and PyYAML (`pip install -r scripts/requirements.txt`). On Windows, use `py` instead of `python` ([docs/windows.md](docs/windows.md)).

```bash
python tasks.py generate   # after editing apps/registry.yaml or adding a tool
python tasks.py check      # registry, tools, policies, exceptions, switches, generated files in sync
python tasks.py test       # unit and integration tests (bash tests are skipped on Windows)
python tasks.py lint       # shellcheck (skipped if not installed)
```

## Design principles

- App teams own the build and Security owns the scans. The app pipeline passes only `appName`; tools, settings, thresholds, exceptions and kill switches are read from this repo at run time. `appName` is checked against the repo that is running, so one app cannot use another app's looser configuration.
- The gate fails closed. A scanner error, a missing or corrupt report, a tool without a policy or an unregistered app fails the gate, and kill switches cannot change that.
- The scan covers what will be merged or deployed. The PR gate scans `refs/pull/<id>/merge`. The image stage scans the image file the build published (sha256 checked), and deployment should reuse that file.
- An app repo cannot switch the scans off. Tool ignore files are removed before scanning, inline suppression comments are ignored and injected environment variables are overwritten. Exceptions and switches can only be declared in this repo, with an approver and an expiry date.
- The envelope does not stop someone who is determined to break it and has the rights to do so. The Security-owned PR gate, the required reviewer on the pipeline file, the Required template check and the daily compliance audit cover that case.
- Versions are pinned. Apps pin the envelope by tag, each tool pins its image and the gate rejects `:latest`.
