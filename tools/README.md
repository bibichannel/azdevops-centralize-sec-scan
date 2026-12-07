# Scanner plugins

Each directory `tools/<name>/` is a scanner. `python tasks.py generate` generates one step per plugin in `modules/generated/<target>-tools.yml`; at run time a step executes only when the tool is enabled for the app in `apps/registry.yaml` (`tools:` / `extra_tools:` / `image.tools`). The step calls `scripts/run-tool.sh <name>`.

| Tool | Kind | Format | Default |
|---|---|---|---|
| `gitleaks` | Secrets | `gitleaks` | ✔ |
| `semgrep` | SAST | `semgrep` | ✔ |
| `trivy` | SCA (dependencies) | `trivy` | ✔ |
| `checkov` | IaC misconfiguration | `sarif` | optional (`extra_tools: [checkov]`) |
| `trivy-image` | Container image (OS/library CVEs, secrets in layers) | `trivy` | ✔ for images the app pipeline publishes (see [docs/image-scanning.md](../docs/image-scanning.md)) |
| `_template` | skeleton, never runs | — | — |

## Contract

```
tools/<name>/
├── tool.env      # required
├── run.sh        # required
└── ...           # tool configuration, mounted read-only at /cfg
```

**`tool.env`** consists of `KEY=VALUE` lines (`source`d by bash and read by the gate):

| Key | Required | Meaning |
|---|---|---|
| `TOOL_IMAGE` | ✔ | Version-pinned image, preferably pinned by digest. Never `:latest` |
| `TOOL_FORMAT` | ✔ | Gate parser: `sarif` (any tool that emits SARIF 2.1.0), or `gitleaks`, `semgrep`, `trivy` |
| `TOOL_SUPPRESSION_FILES` | | Files in the app repo that could silence the tool. `prepare-target.sh` neutralises them at every directory level |
| `TOOL_TARGET` | | `source` (default, scans the app repo checkout) or `image` (scans `$IMAGE_TAR`, runs in the `security_image` stage) |
| `TOOL_SETTINGS` | | Environment variables the plugin reads beyond the contract (e.g. `SEMGREP_RULESETS`). They can only be set in the registry's `settings`; the scan script reloads them from the registry before running, so the app pipeline cannot inject other values. The registry rejects settings no plugin declares |
| `TOOL_SECUREONE_SCANNER` | | Scanner name sent to SecureOne with `<tool>.json`, for example `semgrep`. Leave it empty if SecureOne does not accept this report. See [docs/secureone.md](../docs/secureone.md) |
| `TOOL_DESCRIPTION` | | Short description |

**`run.sh`** is called by `scripts/run-tool.sh` with the environment variables listed in `tools/_template/run.sh`. Rules:

1. It must write the report to `$REPORT_FILE`.
2. **Exit 0 when the scan ran**, whatever it found, because the gate is where pass/fail is decided. Exit non-zero only when the scan could not run. The gate then fails closed.
3. Run the tool with `docker_run` (in `scripts/common.sh`) using the image `$TOOL_IMAGE`. Do not install tools at run time with `pip install` / `curl | sh`.
4. Mount `APP_DIR` read-only if the tool does not need to write. Never print secrets to the log.
5. Honour `ALLOW_INLINE_SUPPRESSIONS`. If the tool has inline-ignore comments, it must be possible to turn them off.
6. Tools that support diff-based scanning use `SCAN_BASELINE_SHA`; tools that scan git history use `SCAN_HISTORY_RANGE`.
7. Right after the `source .../common.sh` line, declare `TOOL="${TOOL:?TOOL is set by scripts/run-tool.sh}"` (as in `_template`): without this line, ShellCheck on the agent treats `$TOOL` as an unassigned variable.
8. Every environment variable the plugin reads (beyond the contract) must be declared in `TOOL_SETTINGS`. Do not read arbitrary pipeline variables: they can be injected by the app pipeline.

For the `sarif` format, the gate takes the severity in this order:

1. `properties["security-severity"]` (a CVSS score) of the result or the rule: ≥9 is CRITICAL, ≥7 is HIGH, ≥4 is MEDIUM, >0 is LOW.
2. Without a CVSS score, `level` is used: `error` is HIGH, `warning` is MEDIUM, `note` is LOW, `none` is INFO.

Results the tool itself marks as suppressed (e.g. by an inline comment) are still counted as normal findings. Exceptions can only be declared in `policies/exceptions*.yaml`.

## Adding a new tool (e.g. `hadolint`)

1. `cp -r tools/_template tools/hadolint`, then edit `tool.env` and `run.sh`.
2. Add thresholds to `policies/security-gates.yaml`:
   ```yaml
   tools:
     hadolint:
       enabled: true
       fail_on: [CRITICAL, HIGH]
       warn_on: [MEDIUM]
   ```
   A tool without a policy is **not allowed to run**: the gate reports an error, and `python tasks.py check` fails too.
3. Run `python tasks.py generate && python tasks.py check && python tasks.py test` (generate adds the tool's step to `modules/generated/`), then open a PR in cicd-security.
4. Release a new envelope (the tool's step lives in the template, see [docs/releasing.md](../docs/releasing.md)).
5. Enable the tool for apps already on the new release, via `extra_tools: [hadolint]`.
6. For a safe rollout, add an `action: audit` switch for the tool in `policies/switches.yaml` for a few days, or set `warn_on` first.
