#!/usr/bin/env bash
# Trivy image scan of a `docker save` tarball. Called by scripts/run-tool.sh.
#
# Input:
#   IMAGE_TAR                path of the image tarball (set by scripts/prepare-image-scan.sh)
# Settings (apps/registry.yaml -> settings):
#   TRIVY_IMAGE_SCANNERS     default "vuln,secret"
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$SEC_DIR/scripts/common.sh"
TOOL="${TOOL:?TOOL is set by scripts/run-tool.sh}"
require_env IMAGE_TAR
[[ -f "$IMAGE_TAR" ]] || die "image tarball not found: $IMAGE_TAR"

CACHE_DIR="${TRIVY_CACHE_DIR:-${AGENT_TEMPDIRECTORY:-/tmp}/trivy-cache}"
mkdir -p "$CACHE_DIR"
SCANNERS="${TRIVY_IMAGE_SCANNERS:-vuln,secret}"
log "trivy-image: scanning $(basename "$IMAGE_TAR") ($(du -h "$IMAGE_TAR" | cut -f1)), scanners: ${SCANNERS}"

trivy() {
  docker_run \
    -v "$(dirname "$IMAGE_TAR"):/image:ro" \
    -v "${TOOL_DIR}:/cfg:ro" \
    -v "${REPORT_DIR}:/reports" \
    -v "${CACHE_DIR}:/cache" \
    --entrypoint trivy \
    "$TOOL_IMAGE" "$@"
}

trivy image \
  --input "/image/$(basename "$IMAGE_TAR")" \
  --ignorefile /cfg/.trivyignore \
  --cache-dir /cache \
  --scanners "$SCANNERS" \
  --format json \
  --output "/reports/${TOOL}.json" \
  --exit-code 0

trivy convert --format sarif --output "/reports/sarif/${TOOL}.sarif" "/reports/${TOOL}.json" \
  || warn "trivy-image: SARIF conversion failed (gate is not affected)"
