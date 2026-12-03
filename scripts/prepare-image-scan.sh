#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# Prepare the image security stage: locate the image tarball downloaded from
# the build stage artifact and write scan-context.json for the gate summary.
#
# Inputs : IMAGE_DIR (downloaded artifact), REPORT_DIR, SCAN_MODE, APP_NAME, SCAN_TOOLS
# Outputs: IMAGE_TAR, SCAN_TARGET_SHA, SCAN_PREPARED=true + $REPORT_DIR/scan-context.json
# -----------------------------------------------------------------------------
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

require_env IMAGE_DIR REPORT_DIR SCAN_MODE APP_NAME SCAN_TOOLS
TAR="$IMAGE_DIR/image.tar"
META="$IMAGE_DIR/image-metadata.json"
[[ -f "$TAR" ]] || die "image tarball not found in the build artifact ($TAR)"
[[ -f "$META" ]] || die "image-metadata.json not found in the build artifact"
mkdir -p "$REPORT_DIR/sarif"

CTX_MODE="$SCAN_MODE" CTX_REPO="$APP_NAME" CTX_TOOLS="$SCAN_TOOLS" \
python3 - "$META" "$REPORT_DIR/scan-context.json" <<'PY'
import json, os, sys
meta = json.load(open(sys.argv[1], encoding="utf-8"))
ctx = {
    "mode": os.environ["CTX_MODE"],
    "repo_name": os.environ["CTX_REPO"],
    "target_sha": meta.get("commit"),
    "description": f"container image {meta.get('image_ref')} ({str(meta.get('image_id', ''))[:19]}) built from {str(meta.get('commit', ''))[:10]}",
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
setvar SCAN_TARGET_SHA "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$META")"
log "image      : $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["image_ref"])' "$META")"
setvar SCAN_PREPARED "true"
