# Guide for application teams

This page is for developers on application teams (app teams). It explains what you need to change in your pipeline, and what to do when the security check reports a problem. If a word is unfamiliar, see the [glossary](glossary.md).

## What changes in your pipeline

Your pipeline is still yours. You still write your own build, test and deploy steps, pick your own agent, and decide whether to build a container image.

There is one requirement: your `azure-pipelines.yml` must `extends` a template from the Security team, called the envelope. The envelope wraps around your pipeline and adds two security checks:

```
security_source ──► buildStages (yours) ──► security_image ──► deployStages (yours)
```

The order is:

1. `security_source` always runs first. It scans the code of the commit being run for leaked passwords, bugs in the code, and vulnerable libraries.
2. Your build stages only run if `security_source` passes. This holds even if you set a different `condition`.
3. `security_image` scans the container image you built (if any).
4. Your deploy stages only run if both security checks pass.

## 1. Getting started

The Security team will send you a starter file called `apps/<app>/app-pipeline.yml`. Then:

1. Copy it to the root of your repository and rename it to `azure-pipelines.yml`.
2. Replace the sample build and deploy steps with your real ones.

A full example is in [examples/dev-01-pipeline/azure-pipelines.yml](../examples/dev-01-pipeline/azure-pipelines.yml). The file looks like this:

```yaml
trigger:
  branches:
    include: [main, dev]

resources:
  repositories:
    - repository: security            # KEEP this name
      type: git
      name: <security-project>/cicd-security
      ref: refs/tags/v2               # envelope version published by the Security team

extends:
  template: templates/envelope.yml@security
  parameters:
    appName: dev-01                   # your app's name in the Security team's list

    buildStages:
      - stage: build
        jobs:
          - job: build
            steps:
              - script: make build test

    deployStages:
      - stage: deploy_dev
        dependsOn: []                 # the security stages are always added for you
        jobs:
          - deployment: deploy
            environment: dev-01-dev
            strategy:
              runOnce:
                deploy:
                  steps:
                    - script: ./deploy.sh
```

There are three things you must not change:

- `extends.template`: the line that points to the Security team's template.
- The `repository: security` block and the repository it points to.
- `appName`: your app's name.

Every change to this file needs the Security team's approval in the pull request. On top of that, an automatic check runs every day (the compliance audit). If the file was changed incorrectly, it reports it to the Security team.

## 2. If you build a container image

If your app runs in a container, you need two more things in your pipeline.

First, add the `save-image` module at the end of the job that builds the image. Second, declare `imageArtifact`, the name under which the image file is saved.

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
                  # artifactName: image          (the default)

    imageArtifact: image
```

Note the `/` at the start of `/modules/steps/save-image.yml`. It is required. Your stages are placed inside `templates/envelope.yml`, so without the `/` Azure looks for the file in the `templates/` folder and fails with *File /templates/modules/steps/save-image.yml not found*. This applies to every cicd-security template you use inside `buildStages` or `deployStages`.

The `save-image` module does the following:

1. Saves the image to a file `image.tar` with `docker save`.
2. Writes `image-metadata.json` with the commit and the sha256 hash of the image file. A sha256 hash is like a fingerprint of the file. Change one byte and the hash is different.
3. Publishes both files as a pipeline artifact, which means later stages can download them.

Then the `security_image` stage downloads the artifact, checks the sha256 hash, scans the image with Trivy, produces an SBOM, and runs the gate. You do not need a container registry for this.

When you deploy, use the exact image file that was scanned. Do not build it again:

```yaml
                  steps:
                    - download: current
                      artifact: image
                    - script: |
                        docker load --input "$(Pipeline.Workspace)/image/image.tar"
                        docker tag dev-01:$(Build.BuildId) myregistry.azurecr.io/dev-01:$(Build.BuildId)
                        docker push myregistry.azurecr.io/dev-01:$(Build.BuildId)
```

The Security team can mark your app as requiring an image (`image.required: true`). In that case, if your pipeline does not publish an image, the `security_image` stage fails.

## 3. Rules for your stages

The envelope sets a few rules for the stages you write. If you break one, the pipeline will not start or will run in the wrong order.

| Rule | Why | If you break it |
|---|---|---|
| Do not name a stage `security_source` or `security_image` | These names are reserved for the security stages | The pipeline does not start, with the error `errors/stage-names-...-are-reserved.yml: File not found` |
| Deployment jobs (`deployment:`) must be in `deployStages` | Deployment must wait for the image scan | The pipeline does not start, with the error `errors/deployment-jobs-must-be-in-deployStages-not-buildStages.yml` |
| cicd-security templates used in a stage need a leading `/`, for example `/modules/...@security` | Your stages sit inside `templates/envelope.yml` | Error `File /templates/modules/... not found` |
| `dependsOn` must be a list, for example `dependsOn: [build]` | The envelope adds the security stages to that list | The pipeline fails to build |
| If a stage must run after another one, write `dependsOn` explicitly | With the envelope, a stage without `dependsOn` only waits for the security stages, not for the stage before it | The stages run in parallel instead of one after another |

Your `condition` still works. But the envelope always adds one more condition: the security stage before it must pass. For example, even if you set `condition: always()` on a build stage, it still does not run when `security_source` fails.

## 4. When the gate reports a problem

When the gate fails, find the cause like this:

1. Open the failed run, pick the **Security - source** stage (or **Security - image**), and open the **Summary** tab (or **Extensions**). The *Security gate* table shows which scanner reported what, in which file and on which line.
2. For a pull request, the problems also show directly on the files in the PR's **Code** tab.
3. For more detail, download the `security-reports-security_source-<n>` artifact. It holds each scanner's original report, `gate-result.json` (with a fingerprint for every finding), `metrics.json` and the SBOM.
4. Fix the problem and push again.

Sometimes a finding is a false positive, or a risk the company accepts. Then you ask the Security team for an exception. Send them:

- For a secret: the finding's fingerprint (from `gate-result.json`).
- For a code finding (SAST): the rule id and the file path.
- Why you think it is not a real problem, or why it is acceptable.
- Until when you need the exception.

The Security team adds the exception to `policies/exceptions/<app>.yaml`. An exception lasts 90 days at most.

Note: you cannot silence findings from your own repository. Ignore files such as `.gitleaksignore`, `.semgrepignore`, `.trivyignore` and comments such as `nosemgrep` or `gitleaks:allow` are all ignored.

If a scanner itself has a problem, for example false positives everywhere after a version upgrade, the Security team can turn on a kill switch to loosen the gate for a while. See [security-gates.md](security-gates.md#5-kill-switch).

## 5. Things you do not need to (and cannot) configure

- Which scanners run, the Semgrep rule sets, which severity blocks, audit or enforce mode: the Security team sets these in the registry and the policies. Changes take effect on the next run, without any change to your repository.
- The agent for the security jobs: the envelope always picks `ubuntu-latest`. That way the scan result does not depend on the machine your team uses.
- Your pipeline variables do not affect the security jobs. Important variables are set again at job level, and scanner settings are reloaded from the registry just before the scan.

## 6. Pull requests have their own check too

Besides your pipeline, every pull request into the main branch also runs the `sec-<app>-pr` pipeline. The Security team owns it and sets it as required Build Validation. It uses the same scan logic as the envelope. The difference is that its YAML file lives in the Security team's repository, so it stays trustworthy even if your pipeline file is changed. In the PR's list of checks it is called *Security gate*.

If you like, you can add your own pipeline as a second Build Validation on PRs. The envelope recognizes runs started by a PR, and then scans exactly the code that will exist after the merge.
