#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# Generic runner for a scanner plugin in tools/<name>/ (contract: tools/README.md)
#
#   run-tool.sh <tool>
#
# - loads tools/<tool>/tool.env (TOOL_IMAGE, TOOL_FORMAT, ...)
# - pulls the pinned image, runs tools/<tool>/run.sh
# - always records the exit code in $REPORT_DIR/<tool>.status for the gate
#   and the duration in $REPORT_DIR/<tool>.duration (telemetry, metrics.json)
# - verifies that $REPORT_DIR/<tool>.json was written (fail closed)
# -----------------------------------------------------------------------------
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

TOOL="${1:-}"
[[ "$TOOL" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "usage: run-tool.sh <tool> (lowercase name of a folder in tools/)"
require_env SEC_DIR REPORT_DIR # APP_DIR / IMAGE_TAR are required by the plugins that use them

TOOL_DIR="$SEC_DIR/tools/$TOOL"
[[ -f "$TOOL_DIR/run.sh" && -f "$TOOL_DIR/tool.env" ]] || die "tool '$TOOL' not found: $TOOL_DIR must contain run.sh and tool.env"

STARTED=$SECONDS
on_exit() {
  local rc=$?
  echo "$((SECONDS - STARTED))" >"$REPORT_DIR/$TOOL.duration" 2>/dev/null || true
  write_status "$rc" "$TOOL"
}
trap on_exit EXIT
load_scan_settings
mkdir -p "$REPORT_DIR/sarif"
REPORT_FILE="$REPORT_DIR/$TOOL.json"
SARIF_FILE="$REPORT_DIR/sarif/$TOOL.sarif"
rm -f "$REPORT_FILE" "$SARIF_FILE"

set -a
# shellcheck disable=SC1090,SC1091
source "$TOOL_DIR/tool.env"
set +a
[[ "${TOOL_TARGET:-source}" == "${SCAN_TARGET:-${TOOL_TARGET:-source}}" ]] \
  || die "tool '$TOOL' scans '${TOOL_TARGET:-source}' but this job scans '${SCAN_TARGET}'"
require_env TOOL_IMAGE TOOL_FORMAT
export TOOL TOOL_DIR REPORT_FILE SARIF_FILE

log "${TOOL}: image ${TOOL_IMAGE}"
docker_pull "$TOOL_IMAGE"
bash "$TOOL_DIR/run.sh"

[[ -f "$REPORT_FILE" ]] || die "${TOOL} did not write $(basename "$REPORT_FILE")"
if [[ "$TOOL_FORMAT" == "sarif" && ! -f "$SARIF_FILE" ]]; then
  cp "$REPORT_FILE" "$SARIF_FILE" # SARIF reports also feed the Scans tab
fi
log "${TOOL}: report written to $(basename "$REPORT_FILE")"
