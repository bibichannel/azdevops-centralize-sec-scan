# cisd-security — Security modules for Azure DevOps pipelines

This repository is owned by the **Security / DevSecOps team**. It provides the **scan modules and security gates** that every application team's pipeline must use, plus the checks that prove they actually use them.

The security team **does not care how application teams build**. Application teams write their own build/deploy (with or without an image), and their pipeline `extends` this repo's **envelope**. The envelope inserts the security stages before and after their stages. What gets scanned and how strict the gates are is decided by this repo at run time, not by the team's pipeline.

## Model

```
                     azure-pipelines.yml  (app team's repo, owned by the team)
                     extends: templates/envelope.yml@security   (pinned to refs/tags/v2)
                                         │
   ┌─────────────────────────────────────▼──────────────────────────────────────┐
   │ security_source ──► team buildStages ──► security_image ──► deployStages     │
   │  source scan + gate     (dependsOn +          image scan +      (run only when│
   │  (always runs first)     condition wrapped)   SBOM + gate       both gates pass)│
   └──────────────────────────────────────────────────────────────────────────────┘
            ▲ tools, settings, thresholds, exceptions, kill switches: read at run time from this repo

   Other layers of protection (app teams cannot change them):
     sec-<app>-pr     PR gate (Build Validation, Required), YAML lives in this repo
     sec-<app>-full   weekly full scan
     compliance audit  daily: pipelines that do not use the envelope / were modified / unregistered repos
     Required template check  on environments / service connections: no envelope = no deployment
```

| Layer | What it blocks | Who owns the YAML |
|---|---|---|
| Envelope (`templates/envelope.yml`) | Build/deploy when code or image has security issues | Security (template), app team (build/deploy part) |
| `sec-<app>-pr` + Build Validation | **Merging** into the default branch | Security |
| Required reviewer on `/azure-pipelines.yml` | Changing the app's pipeline without Security approval | Security (branch policy) |
| Required template check | Deploying with a pipeline that does not extend the envelope | Security (check on the resource) |
| Compliance audit | Detects drift, new repos not yet onboarded, old envelopes | Security |
| `sec-<app>-ci` (`pipeline: managed`) | Scans pushes for apps that **do not yet have** their own pipeline | Security |

## Default tools

| Tool | Purpose | Default gate |
|---|---|---|
| Gitleaks | Secret scanning (git history) | Any secret → **FAIL** |
| Semgrep | SAST | `ERROR` → **FAIL**, `WARNING` → warning |
| Trivy | Dependency / SCA | `CRITICAL` → **FAIL**, `HIGH` → warning |
| Checkov *(optional)* | IaC misconfiguration (SARIF plugin) | warning only |
| Trivy image | CVEs + secrets in the container image | `CRITICAL` with a fix, or a secret → **FAIL** |
| SBOM (Trivy CycloneDX) | Component inventory of the repo and the image | no gate, published with the reports |

## Directory layout

```
cisd-security/
├── templates/
│   ├── envelope.yml               # template every app pipeline must extend
│   └── security-scan.yml          # template for the security-owned pipelines (pr / full / ci)
├── modules/                       # building blocks of the envelope (shared with security-scan.yml)
│   ├── source-scan-job.yml        # source scan + gate job
│   ├── image-scan-job.yml         # image scan + SBOM + gate job
│   ├── vars.yml                   # security job variables (neutralise injected env)
│   ├── steps/resolve.yml          # reads registry + switches at run time
│   ├── steps/gate.yml             # gate + publish reports
│   ├── steps/save-image.yml       # FOR APP TEAMS: save the image as an artifact
│   └── generated/*-tools.yml      # GENERATED: one step per scanner
├── apps/
│   ├── registry.yaml              # SINGLE SOURCE OF TRUTH: which apps, what to scan, image required or not
│   └── <app>/                     # GENERATED: security-pr/full(/ci).yml, app-pipeline.yml (starter)
├── policies/
│   ├── security-gates.yaml        # per-tool thresholds
│   ├── repos/<app>.yaml           # per-app overrides
│   ├── exceptions.yaml, exceptions/<app>.yaml   # time-boxed exceptions (≤ 90 days)
│   ├── switches.yaml              # time-boxed kill switches (≤ 30 days)
│   └── compliance.yaml            # compliance audit configuration
├── tools/                         # scanner plugins (tool.env + run.sh)
├── scripts/
│   ├── resolve_app.py             # registry → the app's tools/settings at run time (+ repo identity check)
│   ├── prepare-target.sh          # commit to scan, range, neutralise suppression files
│   ├── prepare-image-scan.sh      # verify the image artifact (sha256)
│   ├── run-tool.sh, sbom.sh       # run a plugin / generate the SBOM
│   ├── security_gate.py           # central gate (+ switches, metrics.json)
│   ├── generate_pipelines.py      # registry → generated files (+ --check)
│   ├── compliance_audit.py        # compliance checks via the REST API
│   ├── onboard_azure.py           # create pipelines + branch policies with the az CLI
│   ├── configure_checks.py        # attach the Required template check
│   └── quickstart_azure.py        # set up a test environment with one command (REST API, no git/az needed)
├── pipelines/                     # selftest, generate, compliance-audit
├── errors/                        # INTENTIONALLY empty (envelope error messages)
├── examples/dev-01-pipeline/      # sample azure-pipelines.yml for app teams
├── examples/dev-01-smoke/         # "intentionally vulnerable" code to try the gates
├── examples/quickstart-app/       # clean sample app for the quickstart
├── quickstart/azure-demo.yaml     # quickstart configuration (org, repos)
├── tests/                         # unit + integration tests (no Docker / network needed)
├── VERSION                        # envelope version
└── docs/
```

## Documentation

| You are / want to | Read |
|---|---|
| Try it quickly on a test organization | [docs/quickstart.md](docs/quickstart.md) (`scripts/quickstart_azure.py`) |
| An application team | [docs/for-app-teams.md](docs/for-app-teams.md) |
| The security team, first-time setup | [docs/setup-azure-devops.md](docs/setup-azure-devops.md) |
| Add apps / add tools / operate | [docs/scaling.md](docs/scaling.md) |
| Thresholds, exceptions, kill switches, bypass prevention | [docs/security-gates.md](docs/security-gates.md) |
| Images | [docs/image-scanning.md](docs/image-scanning.md) |
| Compliance audit | [docs/compliance.md](docs/compliance.md) |
| Required template check | [docs/required-template-check.md](docs/required-template-check.md) |
| Release the envelope (tags, version bumps) | [docs/releasing.md](docs/releasing.md) |
| Why it is designed this way | [docs/design-decisions.md](docs/design-decisions.md) |
| Windows, no make | [docs/windows.md](docs/windows.md) |
| Self-hosted agents | [docs/self-hosted-agents.md](docs/self-hosted-agents.md) |
| Common errors | [docs/troubleshooting.md](docs/troubleshooting.md) |

## Quick start

To try it out: `python scripts/quickstart_azure.py --apply` sets everything up on a test organization with only a PAT ([docs/quickstart.md](docs/quickstart.md)). For a real rollout:


1. Edit `security.project` and the `apps` list in `apps/registry.yaml`, then run `python tasks.py generate && python tasks.py check`.
2. Push to Azure Repos as `cisd-security` with default branch `main`, then create the tag `v2` (see [releasing.md](docs/releasing.md)).
3. Onboard each app: `python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-01 --pipeline-reviewers <security group email>` (preview), add `--apply` to execute.
4. The app team commits `apps/<app>/app-pipeline.yml` as `azure-pipelines.yml` at the root of their repo and replaces the build/deploy part.
5. Attach the Required template check to environments / service connections: `python scripts/configure_checks.py ...` ([guide](docs/required-template-check.md)).
6. Create the pipelines `pipelines/compliance-audit.yml` (runs daily) and `pipelines/selftest.yml` (Build Validation for this repo).

## Development

No `make` needed. Requires Python ≥ 3.9 and PyYAML (`pip install -r scripts/requirements.txt`). On Windows, use `py` instead of `python` ([docs/windows.md](docs/windows.md)).

```bash
python tasks.py generate   # after editing apps/registry.yaml or adding a tool
python tasks.py check      # registry, tools, policies, exceptions, switches, generated files in sync
python tasks.py test       # unit/integration tests (bash tests skip themselves on Windows)
python tasks.py lint       # shellcheck (skipped if not installed)
```

## Design principles

- **App teams own the build, Security owns the scans.** The app pipeline passes only `appName`. Tools, settings, thresholds, exceptions and kill switches are all read at run time from this repo. `appName` is checked against the running repo, so one app cannot borrow another app's looser configuration.
- **Fail closed:** a scanner error, a missing report, a corrupt report, a tool without a policy, or an unregistered app all fail the gate. Kill switches cannot turn this behaviour off either.
- **Scan exactly what will be merged / deployed:** the PR gate scans `refs/pull/<id>/merge`; the image stage scans exactly the image file the build published (sha256 verified), and deployment should reuse that same file.
- **No bypass from the app repo:** tool ignore files are neutralised, inline comments are ignored, injected environment variables are overwritten. Exceptions and switches can only be declared in this repo, with an approver and an expiry date.
- **Trust but verify:** the envelope is not a sandbox against someone who deliberately tries to break it. That is why there is also a security-owned PR gate, a required reviewer on the pipeline file, the Required template check and a daily compliance audit.
- **Pin everything:** apps pin the envelope by tag; each tool pins its image. The gate rejects `:latest`.
