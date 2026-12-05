#!/usr/bin/env bash
# Gitleaks - secret scanning. Called by scripts/run-tool.sh (contract: tools/README.md).
# Findings never fail this script; only scanner errors do.
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$SEC_DIR/scripts/common.sh"
TOOL="${TOOL:?TOOL is set by scripts/run-tool.sh}"
require_env APP_DIR
require_env SCAN_HISTORY_RANGE

args=(
  git /src
  --config /cfg/gitleaks.toml
  --report-format json
  --report-path "/reports/${TOOL}.json"
  --exit-code 0
  --redact
  --no-banner
)
if [[ "${ALLOW_INLINE_SUPPRESSIONS:-false}" != "true" ]]; then
  args+=(--ignore-gitleaks-allow) # `gitleaks:allow` comments in app code are not honoured
fi
if [[ "$SCAN_HISTORY_RANGE" != "none" ]]; then
  args+=("--log-opts=${SCAN_HISTORY_RANGE}")
  log "gitleaks: scanning commits ${SCAN_HISTORY_RANGE}"
else
  log "gitleaks: scanning full git history"
fi

docker_run \
  -v "${APP_DIR}:/src" \
  -v "${TOOL_DIR}:/cfg:ro" \
  -v "${REPORT_DIR}:/reports" \
  --entrypoint gitleaks \
  "$TOOL_IMAGE" "${args[@]}"
