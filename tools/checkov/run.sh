#!/usr/bin/env bash
# Checkov - IaC scanning, SARIF output. Called by scripts/run-tool.sh.
#
# Without a Prisma Cloud API key Checkov has no per-check severity, so every
# failed check is SARIF level "error" -> HIGH in the gate. Tune the thresholds in
# policies/security-gates.yaml (tools.checkov) accordingly.
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$SEC_DIR/scripts/common.sh"
TOOL="${TOOL:?TOOL is set by scripts/run-tool.sh}"

OUT_DIR="$REPORT_DIR/.${TOOL}-out"
mkdir -p "$OUT_DIR"

docker_run \
  -v "${APP_DIR}:/src:ro" \
  -v "${REPORT_DIR}:/reports" \
  --entrypoint checkov \
  "$TOOL_IMAGE" \
  --directory /src \
  --output sarif \
  --output-file-path "/reports/.${TOOL}-out" \
  --soft-fail \
  --skip-framework secrets sca_package sca_image \
  --quiet --compact

SARIF="$(find "$OUT_DIR" -maxdepth 1 -name '*.sarif' -print -quit)"
if [[ -n "$SARIF" ]]; then
  mv "$SARIF" "$REPORT_FILE"
else
  warn "checkov: no SARIF produced (no IaC files found?) - recording an empty result"
  echo '{"version": "2.1.0", "runs": []}' >"$REPORT_FILE"
fi
