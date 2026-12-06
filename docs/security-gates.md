# Security gate: policies, exceptions, kill switches and bypass prevention

## 1. Common severity scale

The gate maps every finding onto a single scale `CRITICAL > HIGH > MEDIUM > LOW > INFO > UNKNOWN`:

| Tool | Native severity | Mapped to |
|---|---|---|
| Gitleaks | (none) | Every secret → `CRITICAL` |
| Semgrep | `ERROR` / `WARNING` / `INFO` | `HIGH` / `MEDIUM` / `LOW` (kept as is if the rule already uses `CRITICAL/HIGH/MEDIUM/LOW`) |
| Trivy | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `UNKNOWN` | Kept as is |

SARIF tools (e.g. Checkov) use `security-severity` (a CVSS score): ≥9 is CRITICAL, ≥7 is HIGH, ≥4 is MEDIUM, >0 is LOW. Without that score, `level` is used: `error` is HIGH, `warning` is MEDIUM, `note` is LOW.

**Every running tool must have an entry** in `policies/security-gates.yaml`, otherwise the gate fails closed. Thresholds can be overridden per app in `policies/repos/<app>.yaml`. Policies, exceptions and switches are all read from `main` of cicd-security on every run.

Each tool in `policies/security-gates.yaml` has:

- `fail_on`: the levels that block the pipeline (and block the merge for a PR).
- `warn_on`: the levels shown as warnings, not blocking.
- All other levels appear only in the reports/artifacts.
- Trivy additionally has `unfixed_is_warning: true`: CVEs without a fix are only warnings, because developers cannot fix them by upgrading.

## 2. Enforce / audit

```yaml
enforcement:
  pr: enforce
  ci: enforce
  full: enforce
```

During the initial rollout you can set `pr: audit` for 1–2 weeks. During that time developers still see the issues but are not blocked. Then switch to `enforce`.

Note: scanner errors (missing report, tool crash) **always** fail the gate, even in audit mode.

## 3. Scan scope per mode

| Mode | Secrets (Gitleaks) | SAST (Semgrep) | Dependencies (Trivy) |
|---|---|---|---|
| `pr` | The commits in `merge-base(main)..merge-commit` (`SCAN_HISTORY_RANGE`) | Only **new** issues compared to `main` (`--baseline-commit`) | All current manifests |
| `ci` on `dev` | The commits on `dev` not yet in `main` | Only new issues compared to `main` | Everything |
| `ci` on `main` | The commits just merged (`<sha>~1..<sha>`) | All code | Everything |
| `full` | The whole git history | All code | Everything |

Diff-aware mode can be turned off with the app setting `DIFF_AWARE: false` in `apps/registry.yaml`. PRs are then blocked by every existing SAST issue, including old ones.

Trivy has no diff-aware mode: if `main` has a CRITICAL CVE, every PR is blocked until that CVE is fixed or excepted. This is intentional.

## 4. Requesting an exception

1. The developer opens the failed run → artifact `security-reports-N` → `gate-result.json`, and finds the finding to except (fields `fingerprints`, `rule_id`).
2. The developer creates a ticket describing the reason (false positive, accepted risk, fix plan).
3. The Security team opens a PR in cicd-security: an exception for a single app goes in `policies/exceptions/<app>.yaml` (automatically limited to that app), a shared exception goes in `policies/exceptions.yaml`:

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

4. The `selftest` pipeline validates the exception:
   - All required fields are present.
   - The validity is ≤ `max_validity_days` (default 90 days).
   - Gitleaks exceptions must use `fingerprint`.
5. After merging into `main`, re-run the developer's PR (click **Re-queue** on the policy) or the app pipeline. The exception takes effect immediately, even for apps that pin the envelope by tag (the configuration is always read from `main`, see [releasing.md](releasing.md)). The finding appears under *Suppressed by approved exception*.
6. When it expires, the exception automatically stops applying and is listed under *Expired exceptions* in the summary.

Match conditions: `tool` is required. Optional: `id` (rule/CVE), `fingerprint`, `path` (glob), `package`, `repos`. All declared conditions must match at the same time.

Gitleaks fingerprints come in 2 forms:

- `commit:file:rule:line`
- `file:rule:line`

Use the second form if the team uses squash merges, because squash merges change the commit SHA.

**For a real secret:** an exception is NOT the fix. **Rotate/revoke the secret immediately**, remove it from the code, and rewrite history if needed. Exceptions are only for false positives (fake tokens in tests, etc.).

## 5. Kill switch

Exceptions are for **individual findings**. Kill switches are for **incidents**: a freshly upgraded scanner reports mass false positives, a scanner image is broken, a rule blocks a whole app while a hotfix is needed. Switches live in `policies/switches.yaml`, have an approver and an expiry of at most **30 days**, and take effect on the next run after merging into `main`.

| Scope | `action: audit` | `action: off` |
|---|---|---|
| `tool` + `rule` | That rule's findings do not block (become warnings) | That rule's findings are ignored (suppressed) |
| `tool` | The tool's findings do not block | The tool **does not run** (use when the scanner image is broken) |
| `app` | The whole app runs in audit mode | *(not allowed, a tool must be named)* |
| `app` + `tool` (+ `rule`) | As above, but for one app only | As above, but for one app only |

```yaml
switches:
  - tool: semgrep
    rule: python.lang.security.audit.dangerous-subprocess-use
    action: off          # YAML reads an unquoted `off` as false; the gate still understands it
    reason: "Semgrep 1.168 flags every subprocess call (INC-1234)"
    approved_by: security-lead@example.com
    expires: 2026-12-20
```

- Switches **cannot turn off fail-closed**: a scanner error still fails the gate. If a scanner image is broken, use `action: off` for that tool.
- Every active switch appears in the gate summary (*Kill switches in effect*), in `metrics.json` and in the compliance audit. Expired switches stop applying automatically; the audit reminds you to delete them.
- `selftest` rejects switches without an approver, longer than 30 days, for unknown tools/apps, or `off` for a whole app.

## 6. Bypass prevention

| Possible bypass attempt | How it is handled |
|---|---|
| Adding `.gitleaksignore`, `.semgrepignore`, `.trivyignore` to the app repo | `prepare-target.sh` deletes the files declared in `TOOL_SUPPRESSION_FILES` of each enabled tool in a local commit (never pushed) before scanning, logs a warning, and lists them in the summary |
| `gitleaks:allow` / `# nosemgrep` comments | Ignored (`--ignore-gitleaks-allow`, `--disable-nosem`). Can be re-enabled with the setting `ALLOW_INLINE_SUPPRESSIONS: true` |
| Adding a custom `.gitleaks.toml` / `trivy.yaml` / `.checkov.yaml` to the app repo | The pipeline always passes `--config` pointing to `tools/<tool>/` in cicd-security, and these files are also in `TOOL_SUPPRESSION_FILES` |
| Deleting manifest files so Trivy "sees nothing" | Fails if no manifest or lock file is found (`TRIVY_REQUIRE_MANIFEST: true`) |
| Making a scanner crash or time out | The gate fails closed (`<tool>.status` ≠ 0 or a missing report) |
| Removing the security stages from the app pipeline | The envelope always adds them; a pipeline that does not extend the envelope cannot pass the Required template check, and the compliance audit reports an error |
| `condition: always()` or `dependsOn: []` on a build/deploy stage | The envelope adds `security_source` (and `security_image` for deploy) to `dependsOn` and wraps `condition` with `succeeded(...)` |
| Putting a `deployment` job in `buildStages` to deploy before the image scan | The envelope stops the run at compile time; a deployment hidden in a job template is detected by the compliance audit in the expanded YAML |
| Passing another app's `appName` (one in audit mode) | `resolve_app.py` checks the URL of the running repo against the registry and fails on a mismatch |
| Setting pipeline variables `ALLOW_INLINE_SUPPRESSIONS=true`, `TRIVY_CACHE_DIR=<fake DB>`, `SEMGREP_RULESETS=...` | Every setting the scanners read is reloaded from the registry (`CICD_SETTINGS_FILE`) right before scanning, overwriting injected values |
| Setting `BASH_ENV`, `LD_PRELOAD`, `PYTHONPATH`, `DOCKER_HOST`, `PIP_INDEX_URL`, `PATH` | The module's job-level variables override them with empty values; `pip install --isolated` ignores `PIP_*`; `common.sh` drops `PATH` entries pointing into the app checkout |
| Pointing the `security` alias to a fake repo containing `templates/envelope.yml` | The Required template check verifies repo + ref + path; the compliance audit checks the resource's repo name |
| Pinning an old envelope or `refs/heads/<branch>` | Compliance audit (`allowed_envelope_refs`) and the Required template check (ref) |
| Changing the pipeline's YAML path in the UI to another file | Compliance audit: the latest run has no security stages; lock down the *Edit build pipeline* permission |
| Editing `azure-pipelines.yml` | Required reviewer (Security) on that path; the audit lists every commit that changes the file |
| Deploying an image different from the scanned one | `save-image` records the sha256; deploying the scanned artifact itself (`docker load`) is recommended |
| Pointing another repo's Build Validation at the PR pipeline | `prepare-target.sh` compares the PR's project + repo with the checked-out repo |
| Changing YAML/policies in cicd-security | Branch policy, 2 Security reviewers, `selftest`, repo/pipeline permissions (see setup, section 6) |
| Pushing directly to the app's `main` | The branch policy on `main` blocks it |

**The real limit:** the envelope runs in a pipeline the app team can edit, so it is not a sandbox against someone who deliberately tries to break it and has project admin rights. The final guarantee is the layers the app team cannot change: the security-owned PR gate, the required reviewer, the Required template check and the daily compliance audit. A Project Administrator of the app project can always delete branch policies; limit how many people have this right and monitor the Auditing log.

## 7. Reading the results

- **The run's Extensions / Summary tab:** the *Security gate* table with blocking, warning, suppressed, expired exceptions and ignored suppression files.
- **Annotations:** each blocking or warning finding is an error/warning in the log, with file and line.
- **Artifact `security-reports-<stage>-<attempt>`:** the raw report of each tool, `gate-result.json` (normalised results, with fingerprints), `scan-context.json` (which commit was scanned and with what scope), `resolved.json` (tools and settings applied), `metrics.json` (telemetry: per-tool duration, decision, switches), `sbom/*.cdx.json` and `security-summary.md`.
- **Scans tab** (requires the *SARIF SAST Scans Tab* extension): reads the `CodeAnalysisLogs` artifact (SARIF from Semgrep and Trivy, both source and image).
