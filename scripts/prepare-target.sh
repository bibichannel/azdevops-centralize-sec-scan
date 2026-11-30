#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# Decide EXACTLY what of the application repo is scanned, and check it out.
#
#   pr   (Build Validation)  -> the PR merge commit refs/pull/<id>/merge,
#                               secrets: commits in <target>..<merge>,
#                               SAST: diff-aware against the target branch
#   ci   (push dev / main)   -> the commit that triggered the run,
#                               feature branch: commits not yet in main,
#                               default branch: the commits brought by the last merge
#   full (scheduled)         -> default branch, full git history, full SAST
#
# It also neutralises repo-level suppression files (.gitleaksignore,
# .semgrepignore, .trivyignore) so developers cannot silence the scanners from
# the application repository.
#
# Outputs (pipeline variables): SCAN_TARGET_SHA, SCAN_DESCRIPTION,
#   GITLEAKS_SCOPE (range|full), GITLEAKS_LOG_OPTS, SEMGREP_BASELINE (sha|none),
#   SCAN_PREPARED=true  + $REPORT_DIR/scan-context.json
# -----------------------------------------------------------------------------
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

require_env SCAN_MODE APP_DIR REPORT_DIR
DEFAULT_BRANCH="${DEFAULT_BRANCH:-main}"
SEMGREP_DIFF_AWARE="${SEMGREP_DIFF_AWARE:-true}"

BUILD_REASON="$(val "${BUILD_REASON:-}")"
PR_ID="$(val "${PR_ID:-}")"
PR_SOURCE_BRANCH="$(val "${PR_SOURCE_BRANCH:-}")"
PR_TARGET_BRANCH="$(val "${PR_TARGET_BRANCH:-}")"
PR_SOURCE_REPO_URI="$(val "${PR_SOURCE_REPO_URI:-}")"
APP_REF="$(val "${APP_REF:-}")"
APP_VERSION="$(val "${APP_VERSION:-}")"
APP_NAME="$(val "${APP_NAME:-}")"

mkdir -p "$REPORT_DIR/sarif"
cd "$APP_DIR"
git rev-parse --git-dir >/dev/null 2>&1 || die "$APP_DIR is not a git checkout of the application repository"

# Last path segment of a git URL, URL-decoded and lower-cased.
repo_from_url() {
  local u="${1%/}"
  u="${u%.git}"
  u="${u##*/}"
  printf '%b' "${u//%/\\x}" | tr '[:upper:]' '[:lower:]'
}

fetch_branch() {
  git fetch --no-tags --force --quiet origin "+refs/heads/$1:refs/remotes/origin/$1" \
    || die "could not fetch branch '$1' of the application repository (check build service permissions)"
}

APP_REPO="$(repo_from_url "$(git remote get-url origin)")"
[[ -n "$APP_NAME" ]] || APP_NAME="$APP_REPO"

GITLEAKS_SCOPE="full"
GITLEAKS_LOG_OPTS=""
SEMGREP_BASELINE="none"

case "$SCAN_MODE" in
# ----------------------------------------------------------------------------
pr)
  [[ "$BUILD_REASON" == "PullRequest" ]] \
    || die "the PR security pipeline must be queued by the Build Validation policy of the application repo (Build.Reason='PullRequest', got '${BUILD_REASON:-<empty>}')"
  [[ -n "$PR_ID" ]] || die "System.PullRequest.PullRequestId is empty"
  [[ -n "$PR_SOURCE_REPO_URI" ]] || die "System.PullRequest.SourceRepositoryURI is empty, cannot verify which repository the PR belongs to"

  # Guard against Build Validation being attached to the wrong repository: we
  # would otherwise scan PR !<id> of *this* repo and report a false PASS.
  PR_REPO="$(repo_from_url "$PR_SOURCE_REPO_URI")"
  if [[ "$PR_REPO" != "$APP_REPO" ]]; then
    die "PR !${PR_ID} comes from repository '${PR_REPO}' but this pipeline scans '${APP_REPO}'. Point the Build Validation policy of '${PR_REPO}' to its own security pipeline (PRs from forks are not supported)."
  fi

  TARGET="${PR_TARGET_BRANCH#refs/heads/}"
  [[ -n "$TARGET" ]] || die "System.PullRequest.TargetBranch is empty"
  SOURCE="${PR_SOURCE_BRANCH#refs/heads/}"

  git fetch --no-tags --force --quiet origin \
    "+refs/pull/${PR_ID}/merge:refs/remotes/pull/${PR_ID}/merge" \
    "+refs/heads/${TARGET}:refs/remotes/origin/${TARGET}" \
    || die "could not fetch refs/pull/${PR_ID}/merge - the PR probably has merge conflicts with '${TARGET}'. Resolve them and push again."
  git checkout --force --quiet --detach "refs/remotes/pull/${PR_ID}/merge"

  TARGET_SHA="$(git rev-parse HEAD)"
  BASE_SHA="$(git merge-base HEAD "refs/remotes/origin/${TARGET}")"
  GITLEAKS_SCOPE="range"
  GITLEAKS_LOG_OPTS="${BASE_SHA}..${TARGET_SHA}"
  [[ "$SEMGREP_DIFF_AWARE" == "true" ]] && SEMGREP_BASELINE="$BASE_SHA"
  SCAN_BRANCH="$SOURCE"
  DESCRIPTION="PR !${PR_ID} ${SOURCE:-?} -> ${TARGET} (merge commit)"
  ;;
# ----------------------------------------------------------------------------
ci)
  [[ -n "$APP_REF" ]] \
    || die "cannot tell which branch of the application repo triggered this run (resources.repositories.app.ref is empty). The CI security pipeline must be triggered by the 'app' repository resource."
  BRANCH="${APP_REF#refs/heads/}"

  if [[ -n "$APP_VERSION" && "$(git rev-parse HEAD)" != "$APP_VERSION" ]]; then
    git cat-file -e "${APP_VERSION}^{commit}" 2>/dev/null || fetch_branch "$BRANCH"
    git checkout --force --quiet --detach "$APP_VERSION"
  fi
  TARGET_SHA="$(git rev-parse HEAD)"
  fetch_branch "$DEFAULT_BRANCH"

  if [[ "$BRANCH" == "$DEFAULT_BRANCH" ]]; then
    # Post-merge scan: everything the last merge brought in. For a merge
    # commit, <sha>~1..<sha> contains all commits of the merged branch.
    if git rev-parse --quiet --verify "${TARGET_SHA}~1" >/dev/null; then
      GITLEAKS_SCOPE="range"
      GITLEAKS_LOG_OPTS="${TARGET_SHA}~1..${TARGET_SHA}"
    fi
    SEMGREP_BASELINE="none" # report the full state of the default branch
  else
    BASE_SHA="$(git merge-base "$TARGET_SHA" "refs/remotes/origin/${DEFAULT_BRANCH}" || true)"
    if [[ -n "$BASE_SHA" ]]; then
      GITLEAKS_SCOPE="range"
      GITLEAKS_LOG_OPTS="${BASE_SHA}..${TARGET_SHA}"
      [[ "$SEMGREP_DIFF_AWARE" == "true" ]] && SEMGREP_BASELINE="$BASE_SHA"
    else
      warn "branch '${BRANCH}' shares no history with '${DEFAULT_BRANCH}', scanning full history"
    fi
  fi
  SCAN_BRANCH="$BRANCH"
  DESCRIPTION="push to ${BRANCH}"
  ;;
# ----------------------------------------------------------------------------
full)
  BRANCH="${APP_REF#refs/heads/}"
  BRANCH="${BRANCH:-$DEFAULT_BRANCH}"
  fetch_branch "$BRANCH"
  git checkout --force --quiet --detach "refs/remotes/origin/${BRANCH}"
  TARGET_SHA="$(git rev-parse HEAD)"
  SCAN_BRANCH="$BRANCH"
  DESCRIPTION="scheduled full scan of ${BRANCH} (all history)"
  ;;
*)
  die "unknown SCAN_MODE '${SCAN_MODE}' (expected pr|ci|full)"
  ;;
esac

# ---------------------------------------------------------------------------
# Neutralise repo-level suppression files. They are removed in a throw-away
# local commit (never pushed) so that Semgrep's diff-aware mode still sees a
# clean working tree. The secret scan range above ends at TARGET_SHA, so this
# commit is never part of what is scanned for secrets.
# ---------------------------------------------------------------------------
mapfile -t SUPPRESSION_FILES < <(git ls-files -- \
  ':(glob)**/.gitleaksignore' ':(glob)**/.semgrepignore' \
  ':(glob)**/.trivyignore' ':(glob)**/.trivyignore.yaml')
if ((${#SUPPRESSION_FILES[@]} > 0)); then
  for f in "${SUPPRESSION_FILES[@]}"; do
    warn "ignoring repo-level suppression file '${f}' - request an exception in sec-01/policies/exceptions.yaml instead"
  done
  git rm --quiet -- "${SUPPRESSION_FILES[@]}"
  git -c user.name="sec-01 pipeline" -c user.email="sec-01@pipeline.local" \
    commit --quiet --no-verify -m "ci(security): neutralise repo-level suppression files (local only)"
fi

setvar SCAN_TARGET_SHA "$TARGET_SHA"
setvar SCAN_DESCRIPTION "$DESCRIPTION"
setvar GITLEAKS_SCOPE "$GITLEAKS_SCOPE"
setvar GITLEAKS_LOG_OPTS "${GITLEAKS_LOG_OPTS:-none}"
setvar SEMGREP_BASELINE "$SEMGREP_BASELINE"

if [[ "$GITLEAKS_SCOPE" == "range" ]]; then
  SECRET_SCOPE="commits ${GITLEAKS_LOG_OPTS} ($(git rev-list --count "$GITLEAKS_LOG_OPTS") commit(s))"
else
  SECRET_SCOPE="full git history"
fi
if [[ "$SEMGREP_BASELINE" == "none" ]]; then
  SAST_SCOPE="all tracked files"
else
  SAST_SCOPE="new findings only, compared to ${SEMGREP_BASELINE:0:10}"
fi

SUPPRESSIONS_JSON="$(printf '%s\n' "${SUPPRESSION_FILES[@]}")" \
CTX_MODE="$SCAN_MODE" CTX_REPO="$APP_NAME" CTX_BRANCH="$SCAN_BRANCH" CTX_SHA="$TARGET_SHA" \
CTX_DESC="$DESCRIPTION" CTX_GL="$SECRET_SCOPE" CTX_SG="$SAST_SCOPE" CTX_PR="$PR_ID" \
python3 - "$REPORT_DIR/scan-context.json" <<'PY'
import json, os, sys
files = [l for l in os.environ.get("SUPPRESSIONS_JSON", "").splitlines() if l]
ctx = {
    "mode": os.environ["CTX_MODE"],
    "repo_name": os.environ["CTX_REPO"],
    "branch": os.environ["CTX_BRANCH"],
    "target_sha": os.environ["CTX_SHA"],
    "pull_request_id": os.environ["CTX_PR"] or None,
    "description": os.environ["CTX_DESC"],
    "gitleaks_scope": os.environ["CTX_GL"],
    "semgrep_scope": os.environ["CTX_SG"],
    "neutralized_files": files,
}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(ctx, fh, indent=2)
PY

log "target     : ${DESCRIPTION}"
log "commit     : ${TARGET_SHA}"
log "secrets    : ${SECRET_SCOPE}"
log "SAST       : ${SAST_SCOPE}"
setvar SCAN_PREPARED "true"
