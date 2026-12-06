# Guide for application teams

Your pipeline is still yours: you write your own build, test and deploy, choose your own agents, and build an image or not. The only condition is that `azure-pipelines.yml` must **extend the Security team's envelope**. The envelope adds the security stages before and after your stages.

```
security_source ──► buildStages (yours) ──► security_image ──► deployStages (yours)
```

- `security_source` always runs first: secret, SAST and dependency scans on this run's commit, then the gate.
- Your build stages run only when `security_source` passes, **whatever `condition` you set**.
- `security_image` scans the image you publish (if any), generates an SBOM, then gates.
- Deploy stages run only when both security stages pass.

## 1. Getting started

The Security team sends you the starter file `apps/<app>/app-pipeline.yml` (generated from the registry). Copy it to the **root** of your repo as `azure-pipelines.yml`, then replace the example parts. Full example: [examples/dev-01-pipeline/azure-pipelines.yml](../examples/dev-01-pipeline/azure-pipelines.yml).

```yaml
trigger:
  branches:
    include: [main, dev]

resources:
  repositories:
    - repository: security            # KEEP this alias unchanged
      type: git
      name: <project-security>/cicd-security
      ref: refs/tags/v2               # release published by the Security team

extends:
  template: templates/envelope.yml@security
  parameters:
    appName: dev-01                   # your name in the Security team's registry

    buildStages:
      - stage: build
        jobs:
          - job: build
            steps:
              - script: make build test

    deployStages:
      - stage: deploy_dev
        dependsOn: []                 # (the security stages are always added automatically)
        jobs:
          - deployment: deploy
            environment: dev-01-dev
            strategy:
              runOnce:
                deploy:
                  steps:
                    - script: ./deploy.sh
```

What you **must not change**: `extends.template`, the `security` alias and the repo it points to, and `appName`. Every change to this file needs Security team approval (branch policy), and the daily compliance audit reports any deviation.

## 2. If you build a container image

At the end of the job that builds the image, add the `save-image` module and declare `imageArtifact`:

```yaml
    buildStages:
      - stage: build
        jobs:
          - job: image
            steps:
              - script: docker build -t dev-01:$(Build.BuildId) .
              - template: /modules/steps/save-image.yml@security
                parameters:
                  imageRef: dev-01:$(Build.BuildId)
                  # artifactName: image          (default)

    imageArtifact: image
```

**The leading `/` in the path is required.** Your stages are expanded inside `templates/envelope.yml`, so a relative path is resolved from the `templates/` directory (error *File /templates/modules/steps/save-image.yml not found*). This rule applies to every cicd-security template you use inside `buildStages` / `deployStages`.

`save-image` runs `docker save` into `image.tar` with `image-metadata.json` (commit, sha256) and publishes it as a pipeline artifact. The `security_image` stage downloads that artifact, verifies the sha256, scans it with Trivy, generates an SBOM, then gates. No registry is needed.

When deploying, **reuse the exact file that was scanned**:

```yaml
                  steps:
                    - download: current
                      artifact: image
                    - script: |
                        docker load --input "$(Pipeline.Workspace)/image/image.tar"
                        docker tag dev-01:$(Build.BuildId) myregistry.azurecr.io/dev-01:$(Build.BuildId)
                        docker push myregistry.azurecr.io/dev-01:$(Build.BuildId)
```

If the Security team sets `image.required: true` for your app and the pipeline does not publish an image, the `security_image` stage fails.

## 3. Rules for your stages

| Rule | Why | If violated |
|---|---|---|
| Do not name a stage `security_source` / `security_image` | Reserved names | The run does not start, error `errors/stage-names-...-are-reserved.yml: File not found` |
| `deployment:` jobs must be in `deployStages` | Deployment must wait for the image scan | The run does not start, error `errors/deployment-jobs-must-be-in-deployStages-not-buildStages.yml` |
| cicd-security templates used inside a stage need an absolute path: `/modules/...@security` | Stages are expanded inside `templates/envelope.yml` | `File /templates/modules/... not found` |
| `dependsOn` must be a **list** (`dependsOn: [build]`) | The envelope appends `security_source` to the list | Compile error |
| A stage without `dependsOn` depends only on the security stages | The default "depends on the previous stage" no longer applies | Stages run in parallel. To run them in sequence, write `dependsOn` explicitly |

Your `condition` still works, but it is always wrapped with the condition that the security stages `succeeded`. For example, `condition: always()` on a build stage still does **not** run if `security_source` fails.

## 4. When the gate fails

1. Open the run → stage **Security - source** (or **Security - image**) → the **Summary** (or **Extensions**) tab has a *Security gate* table: which tool, what issue, which file/line.
2. Issues also show as annotations on files in the **Code** tab / the PR (for a PR).
3. The artifact `security-reports-security_source-<n>` contains the raw reports, `gate-result.json` (fingerprints), `metrics.json` and the SBOM.
4. Fix the issue and push again.

If it is a false positive or an accepted risk: send the Security team the **fingerprint** (for secrets) or the **rule id + path** (for SAST), the reason and the expiry you want. They add a time-boxed exception (at most 90 days) to `policies/exceptions/<app>.yaml`. Ignore files in your repo (`.gitleaksignore`, `.semgrepignore`, `.trivyignore`, …) and `nosemgrep` / `gitleaks:allow` comments **have no effect**.

Urgent because the scanner itself has a problem (mass false positives after a version bump, a broken scanner image)? The Security team has time-boxed **kill switches**. See [security-gates.md](security-gates.md#5-kill-switch).

## 5. Things you do not need to (and cannot) configure

- Which tools run, the Semgrep ruleset, fail/warn thresholds, audit/enforce mode: set by the Security team in the registry and policies, applied from the next run without changing your repo.
- The agent for the security jobs: always `ubuntu-latest`, chosen by the envelope (so scan results do not depend on the team's agents).
- Your pipeline variables do not affect the security jobs: the important variables are set at job level (overriding pipeline-level variables), and scanner settings are reloaded from the registry right before scanning.

## 6. Merges still have a separate PR gate

Besides your pipeline, PRs into the default branch also run `sec-<app>-pr` (Build Validation, Required), owned by the Security team. It uses the same scan modules, but its YAML lives in the Security repo, so it does not depend on your pipeline file. You will see it in the PR's policy list as *Security gate*.

If you want, you can add your own pipeline as a second Build Validation for PRs. The envelope detects runs triggered by a PR and scans the PR's merge commit.
