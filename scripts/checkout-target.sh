#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# Check out EXACTLY the commit that the source security stage scanned
# (SCAN_TARGET_SHA, an output variable of that stage), so that the image is
# built from the scanned code - never from a ref that may have moved since
# (new push, updated PR merge commit).
# -----------------------------------------------------------------------------
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

require_env APP_DIR
SHA="$(val "${SCAN_TARGET_SHA:-}")"
PR_ID="$(val "${PR_ID:-}")"
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] \
  || die "SCAN_TARGET_SHA is missing or invalid ('${SHA}'): the source security stage must run first and publish it"

cd "$APP_DIR"
if ! git cat-file -e "${SHA}^{commit}" 2>/dev/null; then
  if [[ -n "$PR_ID" ]]; then
    git fetch --no-tags --force --quiet origin "+refs/pull/${PR_ID}/merge:refs/remotes/pull/${PR_ID}/merge" || true
  fi
  git cat-file -e "${SHA}^{commit}" 2>/dev/null \
    || git fetch --no-tags --quiet origin "$SHA" \
    || die "commit ${SHA} is not available in the application repository"
fi
git checkout --force --quiet --detach "$SHA"
[[ "$(git rev-parse HEAD)" == "$SHA" ]] || die "checkout of ${SHA} failed"
setvar SCAN_TARGET_SHA "$SHA"
log "building from the scanned commit ${SHA}"
