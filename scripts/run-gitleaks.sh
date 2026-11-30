#!/usr/bin/env bash
# Secret scanning with Gitleaks. Findings never fail this step: the exit code
# only reflects scanner errors. Pass/fail is decided by security_gate.py.
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

require_env APP_DIR SEC_DIR REPORT_DIR GITLEAKS_IMAGE GITLEAKS_SCOPE
trap 'write_status $? gitleaks' EXIT
mkdir -p "$REPORT_DIR"
rm -f "$REPORT_DIR/gitleaks.json"

args=(
  git /src
  --config /cfg/gitleaks/gitleaks.toml
  --report-format json
  --report-path /reports/gitleaks.json
  --exit-code 0
  --redact
  --no-banner
)
if [[ "${ALLOW_INLINE_SUPPRESSIONS:-false}" != "true" ]]; then
  args+=(--ignore-gitleaks-allow) # `gitleaks:allow` comments in app code are not honoured
fi
if [[ "$GITLEAKS_SCOPE" == "range" ]]; then
  require_env GITLEAKS_LOG_OPTS
  args+=("--log-opts=${GITLEAKS_LOG_OPTS}")
  log "gitleaks: scanning commits ${GITLEAKS_LOG_OPTS}"
else
  log "gitleaks: scanning full git history"
fi

docker_pull "$GITLEAKS_IMAGE"
docker_run \
  -v "${APP_DIR}:/src" \
  -v "${SEC_DIR}/configs:/cfg:ro" \
  -v "${REPORT_DIR}:/reports" \
  --entrypoint gitleaks \
  "$GITLEAKS_IMAGE" "${args[@]}"

[[ -f "$REPORT_DIR/gitleaks.json" ]] || die "gitleaks did not write a report"
log "gitleaks: report written to gitleaks.json"
