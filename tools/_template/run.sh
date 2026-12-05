#!/usr/bin/env bash
# Template scanner plugin - see tools/README.md for the full contract.
#
# Available environment:
#   TOOL, TOOL_DIR, TOOL_IMAGE        this plugin
#   APP_DIR                           checkout of the application repo (scan target)
#   REPORT_FILE                       where the report MUST be written ($REPORT_DIR/<tool>.json)
#   SARIF_FILE                        optional SARIF for the Scans tab
#   SCAN_MODE                         pr | ci | full
#   SCAN_HISTORY_RANGE                git range "<base>..<sha>" or "none" (= full history)
#   SCAN_BASELINE_SHA                 commit to diff against, or "none" (= full scan)
#   ALLOW_INLINE_SUPPRESSIONS         "true" | "false"
#   + the settings declared in TOOL_SETTINGS (tool.env), values from apps/registry.yaml
#
# Rules:
#   * exit 0 when the scan RAN, whatever it found (the gate decides pass/fail)
#   * exit non-zero only when the scan could not run -> the gate fails closed
#   * never print secrets; mount the app repo read-only when possible
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$SEC_DIR/scripts/common.sh"
TOOL="${TOOL:?TOOL is set by scripts/run-tool.sh}"

docker_run \
  -v "${APP_DIR}:/src:ro" \
  -v "${TOOL_DIR}:/cfg:ro" \
  -v "$(dirname "$REPORT_FILE"):/reports" \
  "$TOOL_IMAGE" \
  scan /src --format sarif --output "/reports/$(basename "$REPORT_FILE")" --no-fail-on-findings
