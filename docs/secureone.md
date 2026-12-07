# Sending findings to SecureOne

SecureOne is the platform where the Security team keeps the findings of every app in one place. When this feature is on, every security job sends the report of each scanner to SecureOne after the gate. The Security team can then follow findings across all apps and branches without opening each pipeline run.

The feature is off by default. Only the Security team turns it on, in `apps/registry.yaml`. App teams do not need to change anything.

## What happens in a pipeline run

1. The scanners run and each one writes its report, for example `semgrep.json`.
2. The gate reads the reports and decides pass or fail.
3. The step "Send reports to SecureOne" sends each report to SecureOne, one request per scanner.
4. The reports are published as a pipeline artifact, as before.

Step 3 never changes the result of the gate. If SecureOne cannot be reached or refuses a report, the step shows a warning and the run ends as "partially succeeded". The gate decision stays the same.

Step 3 runs in the same job as the scan. So nobody can change a report between the scan and the upload.

## What is sent

Each request is the same as this `curl` command:

```bash
curl --request POST "https://<secureone>/api/report/upload-webhook/" \
  --header "Authorization: Token <SECUREONE_TOKEN>" \
  --form "scanner=semgrep" \
  --form "file=@semgrep.json;type=application/json" \
  --form "asset_group=<asset group id>" \
  --form 'asset_data={"asset_type":"repository","name":"<project>/<repository>","repo_url":"<repository URL>","branch":"<branch>"}'
```

| Field | Where the value comes from |
|---|---|
| `scanner` | `TOOL_SECUREONE_SCANNER` in `tools/<tool>/tool.env`. Gitleaks sends `gitleaks`, Semgrep sends `semgrep`, Trivy and Trivy image both send `trivy` |
| `file` | The raw JSON report of the scanner (`<tool>.json`) |
| `asset_group` | `secureone.asset_group` in the registry. Every app uses the same id |
| `asset_data.name` | The Azure DevOps project and repository from the registry, for example `commercial-web-app/app-01` |
| `asset_data.repo_url` | The repository URL, without the user name Azure adds to it |
| `asset_data.branch` | The branch that was scanned, for example `main`. For a pull request, the source branch of the PR |

The step also writes `secureone-upload.json` next to the other reports. It lists each scanner and whether its report was sent, skipped or refused. You find it in the `security-reports-*` artifact of the run.

## Which reports are sent

- Every run of every branch is sent: pushes, the weekly full scan, and runs started by hand.
- Pull request scans are not sent by default. The code in a PR is not merged yet, so its findings may never reach the main branch. To send them as well, set `pull_requests: true`.
- A report is skipped when its scanner failed. A scanner that stopped halfway may have written only part of its findings.
- A report is skipped when its tool has no `TOOL_SECUREONE_SCANNER`. Checkov has none, because SecureOne does not accept Checkov reports yet.

## Turn it on

The Security team does these steps once.

### 1. Create a token in SecureOne

Create an API token in SecureOne that can upload reports. If SecureOne lets you limit what a token can do, give it upload rights only. See "Who can read the token" below for why this matters.

### 2. Create the variable group

A variable group is a set of pipeline variables stored in Azure DevOps (Pipelines → Library). Pipelines that are allowed to use the group can read its variables.

Create the group in every project that has security jobs. That means the project of cicd-security and the project of each app, for example `security-centralization` and `commercial-web-app`.

1. Open Pipelines → Library → + Variable group.
2. Name it `cicd-secureone`. If you choose another name, write it in `variable_group` in the registry.
3. Add the variable `SECUREONE_TOKEN` with the token as its value. Click the lock icon so the value is secret.
4. Open Pipeline permissions and add the pipelines that run security jobs: the app pipelines and the `sec-<app>-*` pipelines.

If a pipeline is not allowed to use the group, its next run stops and waits for someone to click Permit.

### 3. Fill in the registry

```yaml
# apps/registry.yaml
secureone:
  enabled: true
  url: https://secureone.example.com   # must be reachable from the agent machines
  variable_group: cicd-secureone
  asset_group: 12                       # SecureOne asset group id, the same for every app
```

Other keys:

- `pull_requests: true` also sends pull request scans.
- `verify_tls: false` skips the certificate check. Use it only for a test server with a self-signed certificate.

Then run:

```bash
python tasks.py generate
python tasks.py check
```

`generate` rewrites `modules/generated/secureone-variables.yml`. That file adds the variable group to every security job. `check` fails if `asset_group` is empty, or if the URL does not start with `http://` or `https://`.

Commit both files and open a PR into `main`.

### 4. When the change reaches each pipeline

| Pipeline | When it starts sending |
|---|---|
| The Security team's pipelines (`sec-<app>-pr`, `-ci`, `-full`) | On the next run after the merge into `main` |
| App pipelines that extend the envelope | After you release a new envelope tag and the app moves to it ([releasing.md](releasing.md)) |

The reason is that `modules/` follows the tag an app pins, and the variable group has to be written into `modules/generated/secureone-variables.yml`. A template cannot read the registry while Azure builds the pipeline.

After that release, the URL, the asset group and `enabled` are read from `main` on every run. So you can change the URL or switch the feature off without a new release. To switch it off quickly, set `enabled: false` on `main`: the step then sends nothing and ends successfully.

## Who can read the token

Any pipeline allowed to use the variable group can read `SECUREONE_TOKEN`. App teams edit their own pipeline files, so an app team could add the group to one of its own jobs and print the token. Azure DevOps does not offer a way to stop this inside a template.

To limit the damage:

- Give the token upload rights only, if SecureOne supports that.
- Only allow the pipelines that need the group (step 2.4). Do not choose "Open access".
- Rotate the token regularly.

The URL is a different case. It comes only from the registry on `main`, never from a pipeline variable. So an app pipeline cannot send the token to another server through this step.

## Add a new scanner

Set `TOOL_SECUREONE_SCANNER` in the new tool's `tool.env` to the scanner name SecureOne expects. Leave it empty if SecureOne does not accept the report. See [tools/README.md](../tools/README.md).

## Common problems

All of these show up as a warning in the "Send reports to SecureOne" step.

- `SECUREONE_TOKEN is empty`: the variable is missing from the group, its name is misspelled, or the pipeline is not allowed to use the group. Check step 2.
- `SecureOne refused the report (HTTP 401)` or `(HTTP 403)`: the token is wrong, has expired or is not allowed to upload.
- `SecureOne refused the report (HTTP 400)`: SecureOne did not accept a field. The rest of the message is SecureOne's answer, and usually names the field. A common cause is an asset group id that does not exist.
- `no answer`: the agent cannot reach the URL. Check the URL, the firewall and the proxy from the agent machine, for example with `curl -I https://secureone.example.com`.
- The step does not appear at all: the feature is off in the envelope version this pipeline uses. See the table in step 4.
- `Variable group was not found or is not authorized`, before any job starts: the group does not exist in this project, or the pipeline is not allowed to use it. Check step 2.

The step tries again up to two times when SecureOne answers 429, 500, 502, 503 or 504, or does not answer at all.
