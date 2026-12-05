#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# Software Bill of Materials (CycloneDX) with the pinned Trivy image of
# tools/trivy. Informational: never gates, published with the reports.
#
#   sbom.sh source   -> $REPORT_DIR/sbom/source.cdx.json  (dependency manifests of the repo)
#   sbom.sh image    -> $REPORT_DIR/sbom/image.cdx.json   (OS + language packages of $IMAGE_TAR)
#
# Setting (apps/registry.yaml): SBOM=false disables it for an app.
# -----------------------------------------------------------------------------
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

TARGET="${1:-}"
[[ "$TARGET" == "source" || "$TARGET" == "image" ]] || die "usage: sbom.sh source|image"
require_env SEC_DIR REPORT_DIR
load_scan_settings
if [[ "${SBOM:-true}" == "false" ]]; then
  log "SBOM disabled for this app (setting SBOM=false)"
  exit 0
fi

TOOL_IMAGE="$(
  # shellcheck disable=SC1091
  source "$SEC_DIR/tools/trivy/tool.env"
  printf '%s' "$TOOL_IMAGE"
)"
OUT="$REPORT_DIR/sbom"
mkdir -p "$OUT"
CACHE_DIR="${AGENT_TEMPDIRECTORY:-/tmp}/trivy-cache"
mkdir -p "$CACHE_DIR"
docker_pull "$TOOL_IMAGE"

if [[ "$TARGET" == "source" ]]; then
  require_env APP_DIR
  docker_run -v "${APP_DIR}:/src:ro" -v "${OUT}:/out" -v "${CACHE_DIR}:/cache" --entrypoint trivy "$TOOL_IMAGE" \
    fs --cache-dir /cache --format cyclonedx --output /out/source.cdx.json /src
else
  require_env IMAGE_TAR
  docker_run -v "$(dirname "$IMAGE_TAR"):/image:ro" -v "${OUT}:/out" -v "${CACHE_DIR}:/cache" --entrypoint trivy "$TOOL_IMAGE" \
    image --cache-dir /cache --format cyclonedx --output /out/image.cdx.json --input "/image/$(basename "$IMAGE_TAR")"
fi
log "SBOM written to sbom/${TARGET}.cdx.json"
