#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# Prepare the image security job: check the image artifact published by the
# app's build (modules/steps/save-image.yml) and write scan-context.json.
#
# Inputs : IMAGE_DIR (downloaded artifact), REPORT_DIR, SCAN_MODE, APP_NAME, SCAN_TOOLS
#          APP_VERSION (optional: commit of this run, compared with the image metadata)
# Outputs: IMAGE_TAR, SCAN_TARGET_SHA, SCAN_PREPARED=true + $REPORT_DIR/scan-context.json
# -----------------------------------------------------------------------------
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

require_env IMAGE_DIR REPORT_DIR SCAN_MODE APP_NAME
load_scan_settings
TAR="$IMAGE_DIR/image.tar"
META="$IMAGE_DIR/image-metadata.json"
[[ -f "$TAR" ]] || die "image.tar not found in the image artifact ($IMAGE_DIR) - publish it with modules/steps/save-image.yml"
[[ -f "$META" ]] || die "image-metadata.json not found in the image artifact - publish it with modules/steps/save-image.yml"
mkdir -p "$REPORT_DIR/sarif"

field() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1])).get(sys.argv[2]); print(v or "")' "$META" "$1"; }
EXPECTED_SHA256="$(field tar_sha256)"
if [[ -n "$EXPECTED_SHA256" ]]; then
  [[ "$(sha256sum "$TAR" | cut -d' ' -f1)" == "$EXPECTED_SHA256" ]] || die "image.tar does not match the sha256 in image-metadata.json"
fi
COMMIT="$(field commit)"
RUN_COMMIT="$(val "${APP_VERSION:-}")"
if [[ -n "$RUN_COMMIT" && -n "$COMMIT" && "$COMMIT" != "$RUN_COMMIT" ]]; then
  warn "the image was built from ${COMMIT:0:10} but this run is for ${RUN_COMMIT:0:10}"
fi

CTX_MODE="$SCAN_MODE" CTX_REPO="$APP_NAME" CTX_TOOLS="${SCAN_TOOLS:-}" \
python3 - "$META" "$REPORT_DIR/scan-context.json" <<'PY'
import json, os, sys
meta = json.load(open(sys.argv[1], encoding="utf-8"))
ctx = {
    "mode": os.environ["CTX_MODE"],
    "repo_name": os.environ["CTX_REPO"],
    "target_sha": meta.get("commit"),
    "description": f"container image {meta.get('image_ref')} ({str(meta.get('image_id', ''))[:19]}) built from {str(meta.get('commit') or '?')[:10]}",
    "tools": os.environ["CTX_TOOLS"].split(),
    "history_scope": "n/a (image scan)",
    "baseline_scope": "n/a (image scan: the whole image is evaluated)",
    "neutralized_files": [],
    "image": meta,
}
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    json.dump(ctx, fh, indent=2)
PY

setvar IMAGE_TAR "$TAR"
setvar SCAN_TARGET_SHA "${COMMIT:-unknown}"
log "image      : $(field image_ref) ($(du -h "$TAR" | cut -f1))"
setvar SCAN_PREPARED "true"
