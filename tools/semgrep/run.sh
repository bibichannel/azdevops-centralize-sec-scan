#!/usr/bin/env bash
# Semgrep - SAST (Community Edition, no login, no metrics).
# Called by scripts/run-tool.sh (contract: tools/README.md).
#
# Settings (apps/registry.yaml -> settings):
#   SEMGREP_RULESETS            registry rulesets, e.g. "p/python p/django" (default p/python)
#   ALLOW_INLINE_SUPPRESSIONS   honour `# nosemgrep` comments (default false)
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$SEC_DIR/scripts/common.sh"
TOOL="${TOOL:?TOOL is set by scripts/run-tool.sh}"
require_env APP_DIR
require_env SCAN_BASELINE_SHA

args=(
  scan
  --metrics=off
  "--json-output=/reports/${TOOL}.json"
  "--sarif-output=/reports/sarif/${TOOL}.sarif"
  --config=/cfg/rules
)
read -ra RULESETS <<<"${SEMGREP_RULESETS:-p/python}"
for ruleset in "${RULESETS[@]}"; do
  args+=("--config=${ruleset}")
done
# Central exclusions (repo-level .semgrepignore files are neutralised)
if [[ -f "$TOOL_DIR/exclude.txt" ]]; then
  while IFS= read -r pattern; do
    pattern="${pattern%%#*}"
    pattern="${pattern//[[:space:]]/}"
    if [[ -n "$pattern" ]]; then args+=("--exclude=${pattern}"); fi
  done <"$TOOL_DIR/exclude.txt"
fi
if [[ "${ALLOW_INLINE_SUPPRESSIONS:-false}" != "true" ]]; then
  args+=(--disable-nosem) # `# nosemgrep` comments in app code are not honoured
fi
if [[ "$SCAN_BASELINE_SHA" != "none" ]]; then
  args+=("--baseline-commit=${SCAN_BASELINE_SHA}")
  log "semgrep: diff-aware scan, only findings introduced after ${SCAN_BASELINE_SHA:0:10}"
else
  log "semgrep: full scan"
fi
args+=(.)

docker_run \
  -e SEMGREP_ENABLE_VERSION_CHECK=0 \
  -e SEMGREP_SEND_METRICS=off \
  -v "${APP_DIR}:/src" \
  -v "${TOOL_DIR}:/cfg:ro" \
  -v "${REPORT_DIR}:/reports" \
  -w /src \
  --entrypoint semgrep \
  "$TOOL_IMAGE" "${args[@]}"
