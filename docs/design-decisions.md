# Design decisions

This page records the important design decisions and the reasons behind them. Each one is written as an ADR (Architecture Decision Record): the context, the options considered, the final decision, and the cost.

If a word is unfamiliar, see the [glossary](glossary.md).

## ADR-1: Every scanner runs in one job, each scanner is a step

### Context

Each scan has to do four things:

1. Work out exactly which commit to scan. For a PR, that is the test-merge commit. For a push, it is the commit that was just pushed.
2. Run every scanner on that exact commit.
3. Collect the scanners' reports.
4. Make one pass or fail decision. For a PR, that decision is the Build Validation result.

Azure Pipelines offers three ways to organize this:

- A: one job, each scanner a step. This is what we use.
- B: one job per scanner running in parallel, plus a gate job at the end.
- C: a separate stage for each scanner, or each phase.

Comparison, where N is the number of scanners:

| | A. 1 job, N steps | B. N parallel jobs + 1 gate job | C. One stage per scanner |
|---|---|---|---|
| Agent machines needed per run | 1 | N + 1 | N + 1 or more |
| Full git history fetches (`fetchDepth: 0`) | 1 | N + 1 | N + 1 or more |
| Downloading the scanners' Docker images | Shared on one machine | Every job downloads again, because Microsoft's machines are always new | As B |
| Every scanner scans the same commit | Naturally true | The commit id must be passed between jobs and checked out again | As B, more complicated |
| Reports reach the gate | Files on the same machine | Publish and download artifacts | As B |
| Parallel jobs used | 1 | Up to N + 1 at once | As B |
| Run time | Sum of all scanners | Slowest scanner plus preparation time | Longest |
| YAML complexity | Low | Medium | High |

### Decision: A

1. Each job needs its own machine. On Microsoft's machines, every job is a brand new virtual machine. The job waits its turn, starts the machine, fetches the app's full history again, runs `prepare-target.sh` again and downloads every image again. With 3 scanners, this preparation happens 4 times, while each scan itself usually takes from a few tens of seconds to a few minutes.
2. Scanning the same commit is a security requirement, not only a speed-up.
   - A PR's test-merge commit (`refs/pull/<id>/merge`) changes whenever the developer pushes more code, or whenever `main` changes.
   - With separate jobs, the Gitleaks job could scan commit X while the Semgrep job, starting a minute later, scans commit Y. The gate would then combine results from two different commits.
   - In one job, `prepare-target.sh` runs once. Every scanner scans the same folder, including after the ignore files are removed.
3. Parallel jobs are limited and cost money.
   - A company usually has only a few parallel jobs. For private projects, Microsoft's free tier has 1.
   - If every run takes 4 jobs, every team's queue gets longer.
   - Running in parallel is only faster when there are always free jobs.
4. The gate needs every report. In one job, reports are just files in `$(REPORT_DIR)`. With separate jobs, you have to publish and download artifacts, set `dependsOn` on every job, and handle a job being skipped or cancelled.
5. Every scanner still runs even when one breaks. Each step has `condition: and(succeededOrFailed(), eq(variables['SCAN_PREPARED'], 'true'))`, so later steps run even if an earlier step failed. The gate makes the decision. If a scanner crashes, the gate fails because of the `<tool>.status` file.
6. Stages are for other things.
   - Stages suit phases with different environments, approvals or checks (build, test, deploy), or when you need to re-run only a failed deploy stage.
   - A scan has none of that. Separate stages only cost more machines, more time and a busier UI.
   - Build Validation only looks at the result of the whole pipeline anyway.

### Accepted cost

- The run time is the sum of all scanners, because they run one after another. With the current scanners (secrets, SAST, SCA), that is acceptable.
- Every scanner shares one time limit (`timeoutInMinutes`) and one machine. If the machine dies, the whole scan has to run again.

### When to switch to B

- When adding a heavy scanner, for example CodeQL that needs to build the code, or DAST, pushes the total time past what developers accept. That is usually around 10 to 15 minutes for a PR.
- When a scanner needs a different kind of machine: Windows, lots of memory, or special network access.
- When there are enough parallel jobs, for example a large pool of your own machines.

The current design is ready for that switch. Each scanner is already a separate unit: `run-tool.sh <tool>` writes its result to `$REPORT_DIR/<tool>.json` and `.status`, and the gate only reads the report folder. To switch, you only change `modules/source-scan-job.yml`:

1. A `prepare` job runs `prepare-target.sh`, then outputs `SCAN_TARGET_SHA`, `SCAN_HISTORY_RANGE` and `SCAN_BASELINE_SHA` as output variables for later jobs.
2. One job per scanner, generated from `tools/` like `modules/generated/`, with `dependsOn: prepare`. Each job fetches the app code, checks out exactly `$SCAN_TARGET_SHA` (without resolving the branch name again), runs `run-tool.sh`, and publishes `$REPORT_DIR` as the artifact `report-<tool>`.
3. A `gate` job with `dependsOn` on every scanner job and `condition: succeededOrFailed()`. It downloads every `report-*` artifact and runs `security_gate.py`.

Scanners, policies, exceptions and the registry need no changes.

### Inside the envelope

The envelope (ADR-5) uses this same module (`modules/source-scan-job.yml`) as the `security_source` stage. Inside the stage, ADR-1 still applies: one job, one step per scanner.

## ADR-2: The Security team's pipelines are generated

Azure DevOps requires the repository name (`resources.repositories[].name`) and its trigger to be written literally in the YAML file. Variables and template parameters cannot be used there. So each app needs its own pipeline files for the Security team's pipelines:

- `security-pr.yml`: checks PRs.
- `security-full.yml`: weekly full scan.
- `security-ci.yml`: scans every push, only for `pipeline: managed` apps.

These files are generated from `apps/registry.yaml`. They only contain the repository declaration and `appName`. The `selftest` pipeline checks they always match the registry.

Scanners and settings are not written into these files. They are read from the registry at run time (ADR-6). So changing a setting does not require regenerating the pipelines.

Rejected option: one shared pipeline that declares every repository and picks the repository at run time based on `resources.triggeringAlias`. Reasons for rejecting it:

- Every team's run history ends up mixed in one place.
- One pipeline can read every repository.
- The logic to pick a repository at run time is more complicated.
- The list of repositories still has to be written literally.

## ADR-3: Each scanner is a plugin, and the gate understands SARIF

Each scanner is a folder `tools/<name>/`. The gate reads the `TOOL_FORMAT` variable to know the report format. If a scanner reports in SARIF, a standard most scanners support, no extra code is needed.

Gitleaks, Semgrep and Trivy keep their own report readers. Their original reports carry more information than SARIF, for example the library name, the fixed version, and a stable fingerprint.

A scanner without a policy may not run. The gate fails, and `python tasks.py check` reports an error too.

## ADR-4: App teams build their own images, the Security team only scans the image file

An earlier version had the Security team build images: the Security pipeline ran `docker build` from a Dockerfile declared in the registry. This was dropped for two reasons:

- The Security team does not know, and should not decide, how an app team builds its image. Teams may use multi-stage builds, build arguments, build-time secrets, buildx, or no Dockerfile at all.
- An image built by the Security team is not the image that gets deployed.

How it works now: the app team builds in `buildStages`, then saves the image with `modules/steps/save-image.yml` (`docker save` plus a sha256 hash). The `security_image` stage scans exactly that file and blocks deployment if there are problems. The registry only keeps one decision of the Security team: whether the app must have an image (`image.required`). Details in [image-scanning.md](image-scanning.md).

## ADR-5: An `extends` envelope, shared security modules, and a compliance audit

### Context

The first model had the Security team own every app's pr, ci and full pipelines. It could block merges, but it could not hook into the app team's build and deployment. There were three problems:

- App teams could not see their own pipeline.
- There was nowhere to say "do not deploy when there are security problems".
- The Security team had to guess how each app is built.

### Decision

1. The envelope: every app pipeline must `extends: templates/envelope.yml@security`. The envelope takes the parameters `buildStages`, `deployStages` (both of type `stageList`), `imageArtifact` and `appName`. Then it:
   - Puts `security_source` first.
   - Adds `security_source` to the `dependsOn` of every build stage, and wraps their `condition` in `succeeded('security_source')`.
   - Puts `security_image` after every build stage.
   - Adds both security stages to the `dependsOn` and `condition` of the deploy stages.
   - Rejects, while the pipeline is being built, stages that use reserved names and `deployment` jobs inside `buildStages`.

   This is the `stageList` plus `${{ each pair in stage }}` pattern that Microsoft's documentation describes for security templates.
2. Shared modules: the envelope and the Security team's pipelines share `modules/source-scan-job.yml` and `image-scan-job.yml`. So a scan in the PR gate and a scan in the app pipeline are the same logic.
3. Checking that the envelope is used, because the envelope only protects pipelines that use it:
   - The Security team is a required reviewer for the app's `/azure-pipelines.yml`.
   - A Required template check on environments and service connections. This blocks beforehand.
   - A daily compliance audit through the REST API. It reads the YAML after Azure has fully built the pipeline (preview API), the latest run, the branch policies, and unregistered repositories. This finds problems after the fact.
4. Keep the Security-owned PR gate (`sec-<app>-pr`). Its YAML file is not in the app repository, so it stays trustworthy even if the app's pipeline file is changed.

### Comparison with practice

- Microsoft, in its Secure Future Initiative, reports that most of its production pipelines run on centrally managed templates. These templates insert code analysis, SBOMs and compliance checks.
- An envelope that uses `stages` of type `stageList` to make every stage wait for the scan stage is a common pattern in Azure Pipelines documentation and 2026 articles.
- LinkedIn describes a model for GitHub Actions with a "stub" workflow file in each repository, change detection, automatic registration of new repositories, multi-level kill switches and metrics collection. This repository has matching parts: generated starter files, the compliance audit, the `unregistered` check, `switches.yaml` and `metrics.json`.
- The GhostAction incident (September 2025) injected malicious workflows into hundreds of repositories. It showed that the pipeline file in an app repository is an easy target. That is why there is a required reviewer on the pipeline file, and the audit has a `pipeline-changes` check.

### Accepted cost

- A stage without `dependsOn` only waits for `security_source`, so such stages run in parallel. If order matters, the team has to write `dependsOn` explicitly.
- The envelope is not a fully isolated environment. Someone who can edit the pipeline and has project admin rights can still break it. The final protection is the set of controls they cannot change (items 3 and 4 above).

## ADR-6: Settings are read at run time, from the `main` branch

An app pipeline only declares `appName`. The first step of every security job (`modules/steps/resolve.yml`) does two things:

1. `load-config.sh` fetches `apps/registry.yaml` and the `policies/` folder from the `main` branch of cicd-security. Meanwhile the code (templates, scripts, scanners) stays at the tag the app uses.
2. `resolve_app.py` does the following:
   - Compares `appName` with the URL of the repository being run.
   - Picks the scanners to run, leaving out any a kill switch turned off.
   - Picks pr or ci mode based on why the pipeline was started (`Build.Reason`).
   - Writes every setting the scanners will read into one file (`CICD_SETTINGS_FILE`).

   The scan scripts reload this file just before they run. So variables the app pipeline set are overwritten.

Why: a new exception, a kill switch or a stricter policy must take effect on the next run. You cannot wait for dozens of teams to change their tag. Logic changes (templates, scripts), on the other hand, follow the tag, so they cannot break every pipeline at once.

Each settings file has a `version` field. If an older envelope meets a file with a newer structure, it uses the settings that came with it and writes a warning, instead of failing every pipeline ([releasing.md](releasing.md)).

A consequence: the list of scanner steps is generated in advance for every plugin (`modules/generated/*-tools.yml`). Each step only runs if its scanner is in the `SCAN_TOOLS_PADDED` variable at run time. Templates cannot read files while Azure builds the pipeline, so this is the only way to decide the list of scanners at run time.

## ADR-7: Kill switches and metrics

Every central blocking system needs a controlled emergency off switch. Without one, when a scanner breaks, pressure from the teams leads to the security check being removed altogether.

`policies/switches.yaml` lets you move a rule, a scanner or an app to audit mode, or turn a scanner or a rule off entirely. Each switch needs an approver, lasts 30 days at most, and cannot turn off the gate's "fail when in doubt" behaviour. Active switches show in the summary, in `metrics.json` and in the compliance audit.

Every time the gate runs, it writes `metrics.json`: which app, what was scanned, which mode, the decision, the time per scanner, the envelope version and the switches in use. The compliance audit records the result and duration of the security stages in each app's latest run. Together these are enough to follow scan times, failure rates and switch use without building anything extra.
