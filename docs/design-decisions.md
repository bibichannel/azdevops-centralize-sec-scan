# Design decisions

## ADR-1: One job, one step per tool (no separate jobs or stages)

### Context

Each run has to do 4 things:
1. Determine exactly which commit to scan (the PR merge commit, the commit just pushed).
2. Run N scanners on **that exact commit**.
3. Collect the reports.
4. Produce a single pass/fail decision. For a PR, this decision is the Build Validation status.

There are 3 ways to organise this in Azure Pipelines:

| | A. 1 job, N steps *(current)* | B. N parallel jobs + 1 gate job | C. A stage per tool / per phase |
|---|---|---|---|
| Agents allocated per run | 1 | N + 1 | ≥ N + 1 |
| Full-history checkout (`fetchDepth: 0`) | once | N + 1 times | ≥ N + 1 times |
| Docker image pulls | shared cache on one machine | every job pulls again (a hosted agent is always a new VM) | as B |
| All tools scan the same commit | trivially true | the SHA must be passed via an output variable and checked out again | as B, more complex |
| Reports reach the gate | local files | publish + download artifacts | as B |
| Parallel job consumption | 1 slot | up to N + 1 slots at once | as B |
| Run time (wall-clock) | sum of all tools | slowest tool + overhead | longest |
| YAML complexity | low | medium | high |

### Decision: A

1. **The job is the unit of agent allocation.** Every job on a Microsoft-hosted agent is a brand-new VM. The job has to wait in the queue, start, check out the app repo again with full history, re-run `prepare-target.sh` and pull every image again. With 3 tools this overhead is repeated 4 times, while each scan itself usually takes from tens of seconds to a few minutes.
2. **Consistency is a security requirement, not just an optimisation.**
   - `refs/pull/<id>/merge` changes whenever the developer pushes again or `main` changes.
   - With separate jobs, the Gitleaks job could scan merge commit X while the Semgrep job (starting a minute later) scans merge commit Y. The gate result would then combine two different commits.
   - In one job, `prepare-target.sh` runs **once**, and every tool scans the same directory tree, including the step that neutralises suppression files.
3. **Parallel jobs are a limited, paid resource.**
   - Organisations usually have only a few slots. For private projects, the free Microsoft-hosted tier has just 1 slot.
   - With N app repos, fanning every run out into 4 jobs lengthens the queue for **every team**.
   - Fan-out is only faster when there are always free slots.
4. **The gate needs every report.** In one job, the reports are just files in `$(REPORT_DIR)`. With separate jobs you must publish/download artifacts, set `dependsOn` on every job, and handle a job being skipped or cancelled.
5. **"Run every tool even if one fails" still works with steps.** Each step has `condition: and(succeededOrFailed(), eq(variables['SCAN_PREPARED'], 'true'))`, and the gate is where the decision is made. If a tool crashes, the gate fails closed thanks to the `<tool>.status` file.
6. **Stages are for something else.**
   - Stages fit phases with different environments, approvals or checks (build → test → deploy), or when "rerun failed stage" is needed for deployment.
   - A scan has none of those. Stages would only add agents, time and a more cluttered UI.
   - Build Validation only looks at the result of the whole pipeline anyway.

### Accepted trade-offs

- **Wall-clock time** is the sum of all tools (run sequentially). With the current set (secrets + SAST + SCA) this is acceptable.
- Everything shares one `timeoutInMinutes` and one agent. If the agent dies, the whole scan has to be re-run.

### When to switch to B (fan-out jobs)

- A **heavy** tool is added, e.g. CodeQL (needs a build), container image scanning after the build, or DAST, pushing the total time beyond what developers accept (typically around 10–15 minutes for a PR).
- A tool needs a **different agent** (Windows, lots of RAM, special network access).
- There are enough parallel jobs (a large self-hosted pool).

The current architecture is ready for this switch. Each tool is already an independent unit (`run-tool.sh <tool>` → `$REPORT_DIR/<tool>.json` + `.status`), and the gate only reads the report directory. To switch, only `modules/source-scan-job.yml` needs to change:

1. A `prepare` job: runs `prepare-target.sh` and exports `SCAN_TARGET_SHA`, `SCAN_HISTORY_RANGE`, `SCAN_BASELINE_SHA` as **output variables**.
2. One job per tool (generated from `tools/` like `modules/generated/`), `dependsOn: prepare`. The job checks out the app, runs `git checkout $SCAN_TARGET_SHA` (without resolving the ref again), runs `run-tool.sh` and publishes `$REPORT_DIR` as the artifact `report-<tool>`.
3. A `gate` job: `dependsOn` all tool jobs, `condition: succeededOrFailed()`, downloads every `report-*` artifact and runs `security_gate.py`.

Tools, policies, exceptions and the registry need no change.

### In the envelope

The envelope (ADR-5) uses this same module (`modules/source-scan-job.yml`) as the `security_source` stage. ADR-1 still applies inside the stage: one job, one step per tool.

## ADR-2: Security-owned pipelines are generated

Azure DevOps requires `resources.repositories[].name` and its `trigger` to be written literally in the YAML (no variables or template parameters). Each app therefore needs its own pipeline files for the Security-owned pipelines: `security-pr.yml` (PR gate), `security-full.yml` (weekly full scan), and `security-ci.yml` for `pipeline: managed` apps.

These files are generated from `apps/registry.yaml` and contain only the resource and `appName`; `selftest` checks that they stay in sync. **Tools and settings are not written into the files**: they are read from the registry at run time (ADR-6), so changing the configuration does not require regenerating pipelines.

**Rejected alternative:** one shared pipeline that declares every repo as a resource and picks the checkout by `resources.triggeringAlias`. Reasons: every team's run history would be mixed; one pipeline would have read access to every repo; the run-time repo selection logic is more complex; the repo list still has to be written literally.

## ADR-3: Tools are plugins, the gate understands SARIF

Each tool is a folder `tools/<name>/`. The gate reads `TOOL_FORMAT`, and for `sarif` (the OASIS standard most scanners support) no extra code is needed. Dedicated parsers are kept only for Gitleaks, Semgrep and Trivy because their native reports are richer (package, fixed version, stable fingerprints).

A tool without a policy cannot run: the gate fails closed, and `python tasks.py check` reports an error too.

## ADR-4: App teams build the image, Security only scans the artifact

The previous version had Security build the image (`docker build` in the Security pipeline, using a Dockerfile declared in the registry). That was dropped because:
- Security does not know, and should not decide, how teams build (multi-stage, build args, build-time secrets, buildx, images built without a Dockerfile...).
- The image Security built was not the image that got deployed.

Instead, the team builds in `buildStages` and publishes the image with `modules/steps/save-image.yml` (`docker save` + sha256). The `security_image` stage scans that artifact and blocks deployment. The registry keeps only one Security decision: whether the app is **required** to have an image (`image.required`). Details: [image-scanning.md](image-scanning.md).

## ADR-5: Envelope `extends` + security modules + compliance audit

### Context

The first model (Security owns the whole pr/ci/full pipelines of every app) could block merges but could not attach to the teams' build/deploy: teams could not see their own pipeline, there was no place for "do not deploy when there are security issues", and Security had to guess how each app was built.

### Decision

1. **Envelope:** every app pipeline `extends: templates/envelope.yml@security`. The envelope takes `buildStages`, `deployStages` (type `stageList`), `imageArtifact` and `appName`, then:
   - puts `security_source` first,
   - adds `security_source` to the `dependsOn` of every build stage and wraps the `condition` with `succeeded('security_source')`,
   - puts `security_image` after all build stages,
   - adds both security stages to the `dependsOn`/`condition` of the deploy stages,
   - rejects at compile time: reserved stage names, `deployment` jobs in `buildStages`.
   This is the `stageList` + `${{ each pair in stage }}` pattern that the Microsoft documentation describes for security templates.
2. **Modules:** the envelope and the security-owned pipelines share `modules/source-scan-job.yml` / `image-scan-job.yml`, so a scan in the PR gate and in the app pipeline is the same logic.
3. **Verifying usage** (the envelope only protects pipelines that use it):
   - A required reviewer (Security) on the app's `/azure-pipelines.yml`.
   - The Required template check on environments / service connections (prevents up front).
   - A daily compliance audit via the REST API, including the **expanded** YAML (preview API), the latest run (timeline), branch policies and unregistered repos (detects afterwards).
4. **Keep the Security-owned PR gate** (`sec-<app>-pr`): its YAML is not in the app repo, so it stays trustworthy even if the app's pipeline file is modified.

### Real-world comparison

- Microsoft (Secure Future Initiative) reports that most of its production pipelines run on centrally managed *governed templates* that inject static analysis, SBOMs and compliance gates.
- The envelope pattern with `stages` as a `stageList` forcing a dependency on the scan stage is a common pattern in 2026 documentation and articles on Azure Pipelines.
- LinkedIn describes a model of "stub" workflows + a drift management system + automatic onboarding of new repos + multi-level kill switches + telemetry for GitHub Actions; this repo has the corresponding components (generated stubs, compliance audit, `unregistered`, `switches.yaml`, `metrics.json`).
- The GhostAction incident (09/2025, malicious workflows injected into hundreds of repos) shows that the pipeline file in the app repo is an attack surface: the reason for the required reviewer on the pipeline file and the `pipeline-changes` audit.

### Trade-offs

- Stages without an explicit `dependsOn` depend only on `security_source` (and run in parallel with each other). Teams must write `dependsOn` explicitly if they need an order.
- The envelope is not a sandbox: someone with permission to edit the pipeline and project admin rights can still break it. The final guarantee is the layers they cannot change (items 3 and 4).

## ADR-6: Configuration is resolved at run time, from `main`

The app pipeline passes only `appName`. The first step of every security job (`modules/steps/resolve.yml`):
1. `load-config.sh` takes `apps/registry.yaml` + `policies/` from `main` of cisd-security, while the code (templates, scripts, tools) is the version at the tag the app pins.
2. `resolve_app.py` checks `appName` against the URL of the running repo, selects the tools (except tools switched `off`), the mode (pr/ci from `Build.Reason`), and writes **every** setting the scanners read into one file (`CISD_SETTINGS_FILE`). The scan scripts reload this file right before running, so variables injected from the app pipeline are overwritten.

Why: an exception, a kill switch or a stricter policy must take effect on the next run; it cannot wait for dozens of teams to change their tag. Conversely, logic changes (templates, scripts) follow the tag so they cannot break every pipeline at once. The configuration has a `version`; an old release that meets a new schema uses its own configuration (with a warning) instead of failing every pipeline ([releasing.md](releasing.md)).

Consequence: the list of scanner steps is pre-generated for **every** plugin (`modules/generated/*-tools.yml`), and each step runs only when the tool is in `SCAN_TOOLS_PADDED` at run time. Template expressions cannot read files at compile time, so this is the only way to make the tool list run-time data.

## ADR-7: Kill switches and telemetry

Every centralised blocking system needs a controlled emergency off switch; otherwise, when a scanner breaks, the pressure leads to the security gate being removed entirely. `policies/switches.yaml` lets you downgrade a rule/tool/app to audit or turn off a tool/rule, with an approver, for at most 30 days, and it **cannot** turn off fail-closed. Switches show up in the summary, `metrics.json` and the compliance audit.

Every gate run writes `metrics.json` (app, target, mode, decision, per-tool duration, envelope version, switches in use); the compliance audit records the result and duration of the security stages in each app's latest run. These two sources are enough to track scan time, failure rate and switch usage without extra infrastructure.
