# Security gate: when it blocks, exceptions, kill switches and bypass protection

The gate is the last step of every security stage. It reads the results of every scanner and decides whether the pipeline may continue or must stop. This page explains what the gate decides on, how to ask for a finding to be ignored, how to loosen the gate during an incident, and how the project defends against tricks to skip the scan.

## 1. One shared severity scale

Each scanner rates severity in its own way. To compare them, the gate maps everything onto one scale, from high to low: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `UNKNOWN`.

| Scanner | The scanner's own levels | The gate maps them to |
|---|---|---|
| Gitleaks | No levels | Every secret is `CRITICAL` |
| Semgrep | `ERROR`, `WARNING`, `INFO` | `HIGH`, `MEDIUM`, `LOW`. If the rule already says `CRITICAL`/`HIGH`/`MEDIUM`/`LOW`, that is kept |
| Trivy | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN` | Kept as is |

Scanners that report in the SARIF format (for example Checkov) can include a CVSS score in the `security-severity` field. The gate maps it like this: 9 and above is CRITICAL, 7 and above is HIGH, 4 and above is MEDIUM, above 0 is LOW. Without a score, the gate uses the `level` field: `error` is HIGH, `warning` is MEDIUM, `note` is LOW.

Every scanner that runs must have an entry in `policies/security-gates.yaml`. If one is missing, the gate fails to be safe. Each entry has these fields:

- `fail_on`: the levels that block the pipeline. For a PR, they block the merge.
- `warn_on`: the levels that only show as warnings and do not block.
- Levels in neither list are only written to the report.
- Trivy also has `unfixed_is_warning: true`. A vulnerability with no fix is only a warning, because a developer cannot fix it by upgrading the library.

Blocking levels can be set per app in `policies/repos/<app>.yaml`. Policies, exceptions and kill switches are all read from the `main` branch of cicd-security on every run, so changes take effect on the next run.

## 2. Two modes: enforce and audit

```yaml
enforcement:
  pr: enforce
  ci: enforce
  full: enforce
```

In `enforce` mode, findings fail the pipeline. In `audit` mode, they only show as warnings. When an app first starts using the gate, you can set `pr: audit` for 1 to 2 weeks. During that time developers still see the findings and can fix them gradually, but they are not blocked yet. Then switch to `enforce`.

Note: if a scanner itself breaks (a missing report, a crashed scanner), the gate always fails, even in audit mode.

## 3. What each mode scans

Pipelines run in three modes. `pr` runs for a pull request. `ci` runs when someone pushes to a branch. `full` runs on a schedule, once a week. Each mode scans a different range:

| Mode | Secrets (Gitleaks) | Code bugs (Semgrep) | Libraries (Trivy) |
|---|---|---|---|
| `pr` | Only the new commits in the PR, from where it branched off `main` to the test-merge commit | Only findings that are new compared to `main` | Every current file that declares libraries |
| `ci` on the `dev` branch | Commits on `dev` that are not in `main` yet | Only findings new compared to `main` | Everything |
| `ci` on the `main` branch | The commits that were just merged | All the code | Everything |
| `full` | The whole git history | All the code | Everything |

"Only new findings" means a finding that already exists on `main` does not block a PR. That way a developer is not blocked by problems someone else left behind. To turn this off for an app, set `DIFF_AWARE: false` in the app's settings in `apps/registry.yaml`. Then every SAST finding in the code blocks the PR, old ones included.

Trivy always checks every library. If `main` uses a library with a CRITICAL vulnerability, every PR is blocked until the library is upgraded or gets an exception. This is on purpose: a vulnerable library needs attention right away, whoever added it.

## 4. Requesting an exception

An exception lets one specific finding be ignored. Use it for a false positive, or for a risk that has been accepted. The process:

1. The developer opens the failed run, downloads the `security-reports-N` artifact and opens `gate-result.json`. They find the finding and note its `fingerprints` or `rule_id` field.
2. The developer opens a ticket explaining why: a false positive, an accepted risk, or a plan to fix it.
3. The Security team opens a PR on cicd-security. An exception for one app goes in `policies/exceptions/<app>.yaml` and only applies to that app. An exception shared by several apps goes in `policies/exceptions.yaml`. For example:

```yaml
exceptions:
  - tool: trivy
    id: CVE-2020-14343
    package: PyYAML
    repos: [dev-01]
    reason: "yaml.load is never called with untrusted input; upgrade tracked in SEC-123"
    ticket: SEC-123
    approved_by: "nguyen.van.a (Security)"
    expires: 2027-01-31
```

4. The `selftest` pipeline checks the exception before it can be merged:
   - All required fields are present.
   - It does not last longer than `max_validity_days` (90 days by default).
   - A Gitleaks exception must use a `fingerprint`.
5. After the merge into `main`, re-run the PR check (click **Re-queue**) or the app's pipeline. The exception takes effect right away, even for apps on an older envelope tag, because settings are always read from `main` (see [releasing.md](releasing.md)). The finding then shows under *Suppressed by approved exception*.
6. When it expires, the exception stops applying by itself and is listed under *Expired exceptions* in the summary.

How an exception matches a finding: `tool` is required. The other fields are optional: `id` (a rule id or a CVE id), `fingerprint`, `path` (a file path, wildcards allowed), `package`, `repos`. Every field you declare must match for the exception to apply.

Gitleaks fingerprints come in two forms:

- `commit:file:rule:line`
- `file:rule:line`

Use the second form if the team merges PRs with squash. A squash merge creates a new commit, so the commit in the first form no longer matches.

For a real secret, an exception is not the answer. Revoke or rotate the secret right away, remove it from the code, and if needed remove it from the git history. Exceptions are only for false positives, such as a fake token in a test file.

## 5. Kill switch

An exception is for one specific finding. A kill switch is for an incident that affects many apps. For example:

- A scanner was just upgraded and reports false positives everywhere.
- A scanner's image is broken and will not run.
- One rule blocks a whole app just when an urgent fix has to go to production.

Kill switches are declared in `policies/switches.yaml`. Each switch needs an approver and lasts 30 days at most. It takes effect on the next run after the merge into `main`.

There are two actions. `audit` turns findings into warnings. `off` ignores the findings or does not run the scanner:

| Scope | `action: audit` | `action: off` |
|---|---|---|
| One rule of one scanner (`tool` + `rule`) | That rule's findings are only warnings | That rule's findings are ignored |
| One scanner (`tool`) | That scanner's findings are only warnings | The scanner does not run. Use this when its image is broken |
| One app (`app`) | The whole app runs in audit mode | Not allowed. You must name a scanner |
| One app and one scanner (`app` + `tool`, optionally `rule`) | As above, but for one app only | As above, but for one app only |

```yaml
switches:
  - tool: semgrep
    rule: python.lang.security.audit.dangerous-subprocess-use
    action: off          # YAML reads an unquoted `off` as false; the gate still understands it
    reason: "Semgrep 1.168 flags every subprocess call (INC-1234)"
    approved_by: security-lead@example.com
    expires: 2026-12-20
```

Things to remember:

- A switch cannot turn off "fail when in doubt". If a scanner breaks, the gate still fails. When a scanner's image is broken, use `action: off` for that scanner so it no longer runs.
- Every active switch shows in the gate summary (*Kill switches in effect*), in `metrics.json` and in the compliance audit. An expired switch stops working by itself, and the audit reminds you to remove it from the file.
- `selftest` rejects a switch without an approver, one that lasts more than 30 days, one that names a scanner or app that does not exist, or `off` for a whole app.

## 6. Bypass protection

The table below lists the ways someone might try to dodge the scan, and how the project stops each one.

| Bypass attempt | How the project stops it |
|---|---|
| Add `.gitleaksignore`, `.semgrepignore`, `.trivyignore` to the app repository | Before scanning, `prepare-target.sh` removes the ignore files of every enabled scanner. This only happens on the agent and is never pushed back to the repository. The gate writes a warning and lists the files in the summary |
| Comments `gitleaks:allow` or `# nosemgrep` in the code | Ignored. The Security team can allow them again with the setting `ALLOW_INLINE_SUPPRESSIONS: true` |
| Add a custom config file (`.gitleaks.toml`, `trivy.yaml`, `.checkov.yaml`) to the app repository | The pipeline always points the scanner to the config in `tools/<tool>/` of cicd-security. The app repository's config files are removed just like ignore files |
| Delete the files that declare libraries so Trivy sees nothing | Trivy fails if it finds no library declaration or lock file (`TRIVY_REQUIRE_MANIFEST: true`) |
| Make a scanner crash or time out | The gate fails, because a report is missing or the exit code is not 0 |
| Remove the security stages from the app pipeline | The envelope always adds them. A pipeline that does not use the envelope is blocked by the Required template check at deployment, and the compliance audit reports it |
| Set `condition: always()` or `dependsOn: []` on a build or deploy stage | The envelope always adds the security stage to `dependsOn`, and adds the condition that the security stage must pass |
| Put a deployment job in `buildStages` to deploy before the image scan | The envelope stops the pipeline while it is being built. If the deployment job is hidden in another template, the compliance audit finds it by reading the fully built YAML |
| Declare the `appName` of another app that is in audit mode | `resolve_app.py` compares the URL of the repository being run with the registry. If they do not match, it fails |
| Set pipeline variables such as `ALLOW_INLINE_SUPPRESSIONS=true`, `TRIVY_CACHE_DIR=<fake DB>`, `SEMGREP_RULESETS=...` | Every scanner setting is reloaded from the registry just before the scan, overwriting values the pipeline set |
| Set `BASH_ENV`, `LD_PRELOAD`, `PYTHONPATH`, `DOCKER_HOST`, `PIP_INDEX_URL`, `PATH` to inject code | The security job sets these to empty. `pip install --isolated` ignores `PIP_*` variables. `common.sh` removes from `PATH` any folder inside the app's code |
| Point `security` to a fake repository that has a `templates/envelope.yml` | The Required template check checks the exact repository, ref and path. The compliance audit checks the repository name |
| Use an old envelope, or point straight at a branch (`refs/heads/<branch>`) | The compliance audit (`allowed_envelope_refs`) and the Required template check (ref) |
| Change the pipeline in the UI so it runs a different YAML file | The compliance audit sees the latest run had no security stage. Lock the *Edit build pipeline* permission |
| Edit `azure-pipelines.yml` | The Security team must approve changes to that path. The audit lists every commit that touched the file |
| Deploy a different image from the one that was scanned | `save-image` records the sha256 hash. Deploy the scanned file itself (`docker load`) |
| Point another repository's Build Validation at the PR pipeline | `prepare-target.sh` compares the PR's project and repository with the repository that was checked out |
| Edit YAML or policies in cicd-security | Branch policies, 2 Security reviewers, `selftest`, and permissions on the repository and pipelines (see [setup-azure-devops.md](setup-azure-devops.md#6-protect-cicd-security-itself)) |
| Push straight to the app's `main` | The branch policy on `main` does not allow it |

The real limit: the envelope runs inside a pipeline the app team can edit. So it cannot stop someone who deliberately wants to break it and has project admin rights. The final protection is the set of controls the app team cannot change: the Security team's PR gate, the required reviewer, the Required template check and the daily compliance audit. A Project Administrator of the app's project can always delete branch policies, so keep that group small and watch the Auditing log.

## 7. Reading the results

After each run, the results are in these places:

- The run's Extensions or Summary tab: the *Security gate* table lists blocking findings, warnings, findings ignored through an exception, expired exceptions, and the ignore files that were removed.
- Annotations: each blocking finding or warning shows as an error or warning line in the log, with its file and line.
- The `security-reports-<stage>-<attempt>` artifact, which holds:
  - Each scanner's original report.
  - `gate-result.json`: the normalized results, with a fingerprint for every finding.
  - `scan-context.json`: which commit was scanned and over what range.
  - `resolved.json`: the scanners and settings that were used.
  - `metrics.json`: how long each scanner took, the gate's decision, and the switches in use.
  - `sbom/*.cdx.json` and `security-summary.md`.
- The Scans tab (needs the *SARIF SAST Scans Tab* extension): shows the `CodeAnalysisLogs` artifact, with the SARIF results of Semgrep and Trivy for both the code and the image.
