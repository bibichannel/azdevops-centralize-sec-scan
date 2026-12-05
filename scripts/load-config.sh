#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# Fetch the CONFIGURATION of cisd-security (apps/registry.yaml + policies/)
# from its default branch into $CISD_CONFIG_DIR.
#
# App pipelines pin the envelope (templates, scripts, tools) to a release tag,
# but the configuration must apply on the next run: a new exception, a kill
# switch or a stricter policy cannot wait for every app to move to a new tag.
# So code comes from the pinned release ($SEC_DIR), data from $CISD_CONFIG_REF.
#
# If the branch cannot be fetched, the configuration of the pinned release is
# used (warning); scripts/resolve_app.py does the same when the configuration
# uses a schema this release does not understand.
# -----------------------------------------------------------------------------
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

require_env SEC_DIR CISD_CONFIG_DIR
REF="$(val "${CISD_CONFIG_REF:-}")"
REF="${REF:-refs/heads/main}"
[[ "$REF" =~ ^refs/heads/[A-Za-z0-9._/-]+$ ]] || die "CISD_CONFIG_REF must be a branch ref, got '${REF}'"

rm -rf "$CISD_CONFIG_DIR"
mkdir -p "$CISD_CONFIG_DIR"
if git -C "$SEC_DIR" fetch --no-tags --depth 1 --quiet origin "+${REF}:refs/remotes/origin/cisd-config" 2>"$CISD_CONFIG_DIR.err"; then
  git -C "$SEC_DIR" archive refs/remotes/origin/cisd-config apps/registry.yaml policies | tar -x -C "$CISD_CONFIG_DIR"
  log "configuration: ${REF} @ $(git -C "$SEC_DIR" rev-parse --short refs/remotes/origin/cisd-config) (code: $(git -C "$SEC_DIR" rev-parse --short HEAD))"
else
  warn "could not fetch ${REF} of the security repository ($(tr '\n' ' ' <"$CISD_CONFIG_DIR.err")) - using the configuration of the pinned release"
fi
rm -f "$CISD_CONFIG_DIR.err"
