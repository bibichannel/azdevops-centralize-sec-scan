#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# Build the application image and save it as a tarball (`docker save`) to be
# published as a pipeline artifact. No registry is involved.
#
# Inputs:
#   APP_DIR, APP_NAME, SCAN_TARGET_SHA
#   IMAGE_DIR          output directory (published as the pipeline artifact)
#   IMAGE_NAME         local image name (default: APP_NAME)
#   IMAGE_DOCKERFILE   Dockerfile path relative to the repo root (default: Dockerfile)
#   IMAGE_CONTEXT      build context relative to the repo root (default: .)
# Outputs:
#   $IMAGE_DIR/image.tar, $IMAGE_DIR/image-metadata.json, variable IMAGE_REF
# -----------------------------------------------------------------------------
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

require_env APP_DIR APP_NAME IMAGE_DIR SCAN_TARGET_SHA
IMAGE_NAME="${IMAGE_NAME:-$APP_NAME}"
DOCKERFILE="${IMAGE_DOCKERFILE:-Dockerfile}"
CONTEXT="${IMAGE_CONTEXT:-.}"

safe_relative() {
  [[ "$1" != /* && "/$1/" != */../* ]] || die "$2 must be a path relative to the repository root without '..' (got '$1')"
}
safe_relative "$DOCKERFILE" "image.dockerfile"
safe_relative "$CONTEXT" "image.context"
[[ "$IMAGE_NAME" =~ ^[a-z0-9][a-z0-9._/-]*$ ]] || die "invalid image name '${IMAGE_NAME}'"
[[ -f "$APP_DIR/$DOCKERFILE" ]] || die "Dockerfile not found: ${DOCKERFILE} (set image.dockerfile in apps/registry.yaml)"
[[ -d "$APP_DIR/$CONTEXT" ]] || die "build context not found: ${CONTEXT}"

IMAGE_REF="${IMAGE_NAME}:${SCAN_TARGET_SHA:0:12}"
mkdir -p "$IMAGE_DIR"

log "building ${IMAGE_REF} from ${DOCKERFILE} (context ${CONTEXT}) at ${SCAN_TARGET_SHA}"
docker build \
  --pull \
  --file "$APP_DIR/$DOCKERFILE" \
  --tag "$IMAGE_REF" \
  --label "org.opencontainers.image.revision=${SCAN_TARGET_SHA}" \
  --label "org.opencontainers.image.title=${APP_NAME}" \
  "$APP_DIR/$CONTEXT"

docker save --output "$IMAGE_DIR/image.tar" "$IMAGE_REF"
IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$IMAGE_REF")"

META_APP="$APP_NAME" META_REF="$IMAGE_REF" META_ID="$IMAGE_ID" META_SHA="$SCAN_TARGET_SHA" \
META_DOCKERFILE="$DOCKERFILE" META_TAR="$IMAGE_DIR/image.tar" \
python3 - "$IMAGE_DIR/image-metadata.json" <<'PY'
import json, os, sys
meta = {
    "app": os.environ["META_APP"],
    "image_ref": os.environ["META_REF"],
    "image_id": os.environ["META_ID"],
    "commit": os.environ["META_SHA"],
    "dockerfile": os.environ["META_DOCKERFILE"],
    "tar_bytes": os.path.getsize(os.environ["META_TAR"]),
}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(meta, fh, indent=2)
PY

setvar IMAGE_REF "$IMAGE_REF"
log "saved ${IMAGE_REF} (${IMAGE_ID}) -> image.tar ($(du -h "$IMAGE_DIR/image.tar" | cut -f1))"
