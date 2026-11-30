#!/usr/bin/env bash
# SAST with Semgrep (Community Edition, no login, no metrics). Findings never
# fail this step: the exit code only reflects scanner errors.
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

require_env APP_DIR SEC_DIR REPORT_DIR SEMGREP_IMAGE SEMGREP_BASELINE
trap 'write_status $? semgrep' EXIT
mkdir -p "$REPORT_DIR/sarif"
rm -f "$REPORT_DIR/semgrep.json" "$REPORT_DIR/sarif/semgrep.sarif"

args=(
  scan
  --metrics=off
  --json-output=/reports/semgrep.json
  --sarif-output=/reports/sarif/semgrep.sarif
  --config=/cfg/semgrep/rules
)
# Registry rulesets, e.g. "p/python p/flask" (template parameter semgrepRulesets)
read -ra RULESETS <<<"${SEMGREP_RULESETS:-p/python}"
for ruleset in "${RULESETS[@]}"; do
  args+=("--config=${ruleset}")
done
# Central exclusions (repo-level .semgrepignore files are neutralised)
if [[ -f "$SEC_DIR/configs/semgrep/exclude.txt" ]]; then
  while IFS= read -r pattern; do
    pattern="${pattern%%#*}"
    pattern="${pattern//[[:space:]]/}"
    [[ -n "$pattern" ]] && args+=("--exclude=${pattern}")
  done <"$SEC_DIR/configs/semgrep/exclude.txt"
fi
if [[ "${ALLOW_INLINE_SUPPRESSIONS:-false}" != "true" ]]; then
  args+=(--disable-nosem) # `# nosemgrep` comments in app code are not honoured
fi
if [[ "$SEMGREP_BASELINE" != "none" ]]; then
  args+=("--baseline-commit=${SEMGREP_BASELINE}")
  log "semgrep: diff-aware scan, only findings introduced after ${SEMGREP_BASELINE:0:10}"
else
  log "semgrep: full scan"
fi
args+=(.)

docker_pull "$SEMGREP_IMAGE"
docker_run \
  -e SEMGREP_ENABLE_VERSION_CHECK=0 \
  -e SEMGREP_SEND_METRICS=off \
  -v "${APP_DIR}:/src" \
  -v "${SEC_DIR}/configs:/cfg:ro" \
  -v "${REPORT_DIR}:/reports" \
  -w /src \
  --entrypoint semgrep \
  "$SEMGREP_IMAGE" "${args[@]}"

[[ -f "$REPORT_DIR/semgrep.json" ]] || die "semgrep did not write a report"
log "semgrep: report written to semgrep.json"
