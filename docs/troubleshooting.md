# Troubleshooting

### The PR shows "1 required check not yet run" and the build never runs
- The pipeline YAML is not yet on the **default branch** of cicd-security. Merge it into `main`.
- The pipeline has not been permitted to use the dev-01 resource: open the waiting run and click **Permit**.
- The PR is a **Draft**: draft PRs do not trigger Build Validation.

### `the PR security pipeline must be queued by the Build Validation policy`
You ran `sec-<app>-pr` by hand. This pipeline can only run when queued by dev-01's branch policy. For a manual scan, run `sec-<app>-ci` or `sec-<app>-full`.

### `could not fetch refs/pull/<id>/merge`
- The PR has merge conflicts, so Azure Repos cannot create a merge commit. Resolve the conflicts and push again.
- The build service has no Read permission on dev-01 (see setup, section 4).

### `PR !N comes from repository 'X' but this pipeline scans 'Y'`
Repo X's Build Validation points at repo Y's pipeline by mistake. Onboard X as a separate app (`docs/scaling.md`). PRs from forks are not supported either.

### `cannot tell which branch of the application repo triggered this run`
- The template reads the app's branch via `$[ resources.repositories.app.ref ]` (a runtime expression, in `modules/vars.yml`). The macro form `$(resources.repositories.app.ref)` is **not** substituted by Azure. If you write your own template, use `$[ ... ]`.
- If the variable is still empty, the script picks the branch whose tip matches the checked-out commit. The error remains only when that commit is not the tip of any branch. This happens when you run manually and pick a specific commit under *Resources*: pick a branch instead of a commit.
- Do not add a CI trigger for cicd-security itself. Keep `trigger: none` and use only `resources.repositories[].trigger`.

### `sec-<app>-ci` does not run on push
- Repository resource triggers only work with Azure Repos Git in the same organization.
- Check that the pipeline has been permitted to access dev-01.
- Check whether *Override the YAML trigger* is enabled in the UI.
- If dev-01 is in another project, grant cross-project read access (setup, section 10). Do not turn off *Limit job authorization scope*.

### Pushing to dev while a PR is open → runs twice
This is expected: `sec-<app>-ci` runs for the push, `sec-<app>-pr` runs for the PR. If you only want PR scans, remove that branch from the app's `ci_branches` in `apps/registry.yaml` and run `python tasks.py generate`.

### Gate `ERROR - scan incomplete, failing closed`
A scanner failed. Check the log of the corresponding step. Common causes:
- **Semgrep:** could not download rules from `semgrep.dev` (network/proxy).
- **Trivy:** could not download the vulnerability DB (rate limit or network). A re-run usually fixes it. On a self-hosted agent you can use a DB mirror via `--db-repository`.
- **Docker** is not available on the agent (self-hosted).

### `no Python dependency manifest found`
dev-01 has no `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock` or `pyproject.toml`. Add one (preferably a lock file with pinned versions so Trivy also sees transitive dependencies). If the repo really has no dependencies, set `TRIVY_REQUIRE_MANIFEST: false` in the app's `settings`.

### Gitleaks reports an old secret in a `full` run
That is exactly what full mode is for. Rotate the secret, then request an exception by `fingerprint` (form `file:rule:line`), or rewrite history if needed.

### `python: command not found` / `UsePythonVersion` fails on self-hosted
Install Python 3.12 into the agent's tool cache, or replace this task with a Docker image that has Python.

### `tool 'x' has no policy` / `unknown tool`
The tool is enabled for the app but `policies/security-gates.yaml` has no `tools.<x>`, or the folder `tools/<x>/` does not exist. Run `python tasks.py check` for the full error.

### `generated pipelines are out of date` in selftest
Someone edited `apps/registry.yaml` without running `python tasks.py generate`, or edited files in `apps/<app>/` by hand. Run `python tasks.py generate` and commit again.

### The `sec-<app>-pr` pipeline cannot be selected in Build Validation
The pipeline is in a different project from the app repo, and Build Validation only lists pipelines of the same project. Create `sec-<app>-pr` separately in the app's project, pointing its YAML to cicd-security; `-full` (and `-ci`) stay in the cicd-security project (see `setup-azure-devops.md` section 10).

### `TF401019` / `repository ... does not exist or you do not have permissions` when checking out cicd-security
The build service identity of the project holding the pipeline cannot read the other project or repo. It needs **both**: *View project-level information* on the other project (e.g. by adding it to the Readers group) and Read on the repo; repo permission alone still gives TF401019. The app pipeline and `sec-<app>-pr` (in the app project) need to read `cicd-security`; `-ci`/`-full` (in the security project) need to read the app repo. See `setup-azure-devops.md` sections 4 and 10.

## Envelope (app pipelines)

### `/errors/<file-name>.yml: File not found` as soon as the run is queued
The envelope rejected your stages; the file name is the reason:
- `stage-names-security_source-and-security_image-are-reserved.yml`: rename the stage.
- `deployment-jobs-must-be-in-deployStages-not-buildStages.yml`: move the `deployment:` job to `deployStages`.
See [for-app-teams.md](for-app-teams.md#3-rules-for-your-stages).

### `The 'buildStages' parameter is not a valid StageList` ... `File /templates/modules/... not found`
A cicd-security template is referenced inside `buildStages` / `deployStages` with a relative path. Stages are expanded inside `templates/envelope.yml`, so Azure resolves the path from `templates/`. Use an absolute path: `- template: /modules/steps/save-image.yml@security`.

### `Expected a sequence` / compile error on `dependsOn`
`dependsOn` in `buildStages` / `deployStages` must be a list: `dependsOn: [build]`, not `dependsOn: build`.

### `application 'x' is not registered in cicd-security apps/registry.yaml`
`appName` is misspelled or the app has not been onboarded. Contact the Security team.

### `this pipeline scans repository 'a/b' but appName 'x' is registered for 'c/d'`
`appName` must be the registry name of **this very repo**. If the repo was renamed or moved to another project, the Security team updates `repository` / `project` in the registry.

### `requires an image scan for <app>, but this pipeline publishes no image`
The registry sets `image.required: true` for the app. Add `/modules/steps/save-image.yml@security` (with the leading `/`) to the job that builds the image and set `imageArtifact` ([for-app-teams.md](for-app-teams.md#2-if-you-build-a-container-image)).

### `image.tar does not match the sha256 in image-metadata.json`
The image artifact was modified or republished after `save-image`. Publish the artifact only with the `save-image` module.

### `could not fetch refs/heads/main of the security repository - using the configuration of the pinned release`
The app project's build service could not fetch `main` of cicd-security (usually a permission issue). The job still runs with the configuration shipped with the tag, so new exceptions/switches do not apply yet. Grant **Read** on cicd-security to `<app project> Build Service (<org>)`.

### `... has schema version N, this envelope release supports M`
The configuration on `main` has moved to a new schema that the release the app pins does not understand. The job uses the release's configuration (warning). Move the app's `ref` to the new release ([releasing.md](releasing.md)).

### `unknown tool 'x'` when the app uses an old tag
The registry on `main` enables a tool the app's release does not have. Bump the app's `ref`, or enable the tool only for apps on the new release.

### `CICD_SETTINGS_FILE is not set`
A scan script ran without the preceding resolve step. This only happens when modules are assembled differently from the envelope. Always use `modules/source-scan-job.yml` / `image-scan-job.yml`.
