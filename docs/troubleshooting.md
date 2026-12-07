# Troubleshooting

Each entry below starts with the error message or symptom you see, then explains the cause and the fix. The first part covers the Security team's pipelines. The second part covers app pipelines that use the envelope.

## The Security team's pipelines

### The PR shows "1 required check not yet run" and the pipeline never runs

Three common causes:

- The pipeline's YAML file is not on the default branch of cicd-security yet. Merge it into `main`.
- The pipeline is not allowed to use the app repository yet. Open the waiting run and click **Permit**.
- The PR is a **Draft**. Draft PRs do not trigger Build Validation.

### `the PR security pipeline must be queued by the Build Validation policy`

You ran `sec-<app>-pr` by hand. This pipeline only runs when the app repository's branch policy starts it. To scan by hand, run `sec-<app>-ci` or `sec-<app>-full`.

### `could not fetch refs/pull/<id>/merge`

`refs/pull/<id>/merge` is the temporary commit Azure Repos creates when it test-merges a PR. This error happens when:

- The PR has a merge conflict, so Azure cannot create the test-merge commit. Resolve the conflict and push again.
- The build service cannot read the app repository (see [setup-azure-devops.md](setup-azure-devops.md), section 4).

### `PR !N comes from repository 'X' but this pipeline scans 'Y'`

Repository X's Build Validation points at repository Y's pipeline by mistake. Register X as its own app ([scaling.md](scaling.md)). Also, PRs from a fork of the repository are not supported.

### `cannot tell which branch of the application repo triggered this run`

- The template reads the app's branch name through the expression `$[ resources.repositories.app.ref ]` in `modules/vars.yml`. That expression is evaluated at run time. Azure does not fill in the `$(resources.repositories.app.ref)` form. If you write your own template, use the `$[ ... ]` form.
- If the variable is still empty, the script looks for a branch whose latest commit is the commit that was checked out. The error only remains when that commit is not the latest commit of any branch. This usually happens when you run by hand and pick a specific commit under *Resources*. Pick a branch instead of a commit.
- Do not add a CI trigger to the cicd-security repository itself. Keep `trigger: none` and only use `resources.repositories[].trigger`.

### `sec-<app>-ci` does not run on push

- Repository triggers only work for Azure Repos Git repositories in the same organization.
- Check that the pipeline is allowed to use the app repository.
- Check whether *Override the YAML trigger* is turned on in the UI. If it is, the trigger in the YAML file is ignored.
- If the app repository is in a different project, grant read access across the two projects ([setup-azure-devops.md](setup-azure-devops.md), section 10). Do not turn off *Limit job authorization scope*.

### Pushing to `dev` while a PR is open runs the pipeline twice

That is expected. `sec-<app>-ci` runs for the push and `sec-<app>-pr` runs for the PR. If you only want the PR scan, remove that branch from the app's `ci_branches` in `apps/registry.yaml`, then run `python tasks.py generate`.

### The gate reports `ERROR - scan incomplete, failing closed`

A scanner broke partway through, so the gate failed to be safe. Look at the log of that scanner's step. Common causes:

- Semgrep: could not download its rules from `semgrep.dev`, usually because of the network or a proxy.
- Trivy: could not download its vulnerability data, because of a download limit or the network. Running again usually fixes it. On your own agent you can use a copy of the data through the `--db-repository` option.
- Docker is not installed on your own agent machine.

### `no Python dependency manifest found`

The app repository has no file that declares libraries: `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock` or `pyproject.toml`. Add one. A lock file with exact versions is best, so Trivy also sees the libraries pulled in indirectly. If the repository really uses no libraries, set `TRIVY_REQUIRE_MANIFEST: false` in the app's `settings`.

### Gitleaks reports an old secret in a `full` run

That is exactly what full mode is for: it scans the whole git history. Rotate or revoke the secret. Then request an exception by `fingerprint` in the form `file:rule:line`, or remove the secret from the git history if needed.

### `python: command not found`, or `UsePythonVersion` fails on your own agent

Install Python on the agent machine (see [self-hosted-agents.md](self-hosted-agents.md)), or use a Docker image that already has Python.

### `tool 'x' has no policy` or `unknown tool`

A scanner is turned on for the app, but there is no `tools.<x>` entry in `policies/security-gates.yaml`, or no `tools/<x>/` folder. Run `python tasks.py check` to see the full error.

### `generated pipelines are out of date` in selftest

Someone changed `apps/registry.yaml` without running `python tasks.py generate`, or edited a file in `apps/<app>/` by hand. Run `python tasks.py generate` and commit again.

### You cannot pick the `sec-<app>-pr` pipeline in Build Validation

Build Validation only lists pipelines in the same project as the repository. Your pipeline is in another project. Create a separate `sec-<app>-pr` in the app's project, with its YAML file pointing to cicd-security. The `-full` and `-ci` pipelines stay in the cicd-security project (see [setup-azure-devops.md](setup-azure-devops.md), section 10).

### `TF401019` or `repository ... does not exist or you do not have permissions` when fetching cicd-security

The build service of the project holding the pipeline cannot read the other project or repository yet. It needs both: *View project-level information* on the other project (for example by joining the Readers group) and Read on the repository. With only the repository permission, you still get TF401019.

Which pipeline needs to read which repository:

- The app pipeline and `sec-<app>-pr` (in the app project) need to read `cicd-security`.
- `-ci` and `-full` (in the security project) need to read the app repository.

See [setup-azure-devops.md](setup-azure-devops.md), sections 4 and 10.

## App pipelines (envelope)

### `/errors/<file-name>.yml: File not found` as soon as you start a run

The envelope rejected one of your stages. The file name in the message is the reason:

- `stage-names-security_source-and-security_image-are-reserved.yml`: you used a reserved stage name. Rename the stage.
- `deployment-jobs-must-be-in-deployStages-not-buildStages.yml`: you put a `deployment:` job in `buildStages`. Move it to `deployStages`.

See [for-app-teams.md](for-app-teams.md#3-rules-for-your-stages).

### `The 'buildStages' parameter is not a valid StageList` ... `File /templates/modules/... not found`

You used a cicd-security template in `buildStages` or `deployStages` without a leading `/` in the path. Your stages sit inside `templates/envelope.yml`, so Azure looks for the file in the `templates/` folder. Start the path with `/`, for example `- template: /modules/steps/save-image.yml@security`.

### `Expected a sequence`, or an error at `dependsOn`

`dependsOn` in `buildStages` and `deployStages` must be a list: `dependsOn: [build]`, not `dependsOn: build`.

### `application 'x' is not registered in cicd-security apps/registry.yaml`

`appName` is misspelled, or the app has not been registered. Contact the Security team.

### `this pipeline scans repository 'a/b' but appName 'x' is registered for 'c/d'`

`appName` must be the name of this very repository in the registry. If the repository was just renamed or moved to another project, the Security team needs to update `repository` or `project` in the registry.

### `requires an image scan for <app>, but this pipeline publishes no image`

The registry marks this app as requiring an image (`image.required: true`). Add `/modules/steps/save-image.yml@security` (with the leading `/`) to the job that builds the image, and declare `imageArtifact` ([for-app-teams.md](for-app-teams.md#2-if-you-build-a-container-image)).

### `image.tar does not match the sha256 in image-metadata.json`

The image file was changed or published again after the `save-image` step. Only publish images with the `save-image` module.

### `could not fetch refs/heads/main of the security repository - using the configuration of the pinned release`

The app project's build service cannot read the `main` branch of cicd-security, usually because of a missing permission. The job still runs, but with the settings that came with the tag. So new exceptions and kill switches do not apply yet. Grant **Read** on cicd-security to `<app project> Build Service (<org>)`.

### `... has schema version N, this envelope release supports M`

The settings files on `main` moved to a new structure that the app's envelope version does not understand yet. The job uses the settings that came with the older version and writes a warning. Move the app's `ref` to the new version ([releasing.md](releasing.md)).

### `unknown tool 'x'` when the app uses an old tag

The registry on `main` turns on a scanner the app's envelope version does not have. Move the app's `ref` to the new version, or only turn that scanner on for apps already on the new version.

### A warning in the "Send reports to SecureOne" step

The reports could not be sent to SecureOne. The gate result is not affected, and the run shows "partially succeeded". The message says why, for example an empty token or an HTTP error. See the list of common problems in [secureone.md](secureone.md#common-problems).

### `CICD_SETTINGS_FILE is not set`

A scan script ran without the settings step (resolve) before it. This only happens if you put the modules together differently from the envelope. Always use `modules/source-scan-job.yml` and `image-scan-job.yml`.
