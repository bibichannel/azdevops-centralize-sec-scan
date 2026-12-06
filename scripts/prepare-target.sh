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
# It also neutralises repo-level suppression files declared by the enabled
# tools (TOOL_SUPPRESSION_FILES in tools/<tool>/tool.env, e.g. .gitleaksignore,
# .semgrepignore) so developers cannot silence the scanners from the app repo.
#
# Outputs (pipeline variables, tool-neutral so every plugin can use them):
#   SCAN_TARGET_SHA, SCAN_DESCRIPTION,
#   SCAN_HISTORY_RANGE  "<base>..<sha>" or "none" (= full git history)
#   SCAN_BASELINE_SHA   commit for diff-aware scanners, or "none" (= full scan)
#   SCAN_PREPARED=true  + $REPORT_DIR/scan-context.json
# -----------------------------------------------------------------------------
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

require_env SCAN_MODE APP_DIR REPORT_DIR SEC_DIR
load_scan_settings
DEFAULT_BRANCH="${DEFAULT_BRANCH:-main}"
DIFF_AWARE="${DIFF_AWARE:-true}"
SCAN_TOOLS="${SCAN_TOOLS:-gitleaks semgrep trivy}"

BUILD_REASON="$(val "${BUILD_REASON:-}")"
PR_ID="$(val "${PR_ID:-}")"
PR_SOURCE_BRANCH="$(val "${PR_SOURCE_BRANCH:-}")"
PR_TARGET_BRANCH="$(val "${PR_TARGET_BRANCH:-}")"
PR_SOURCE_REPO_URI="$(val "${PR_SOURCE_REPO_URI:-}")"
APP_REF="$(val "${APP_REF:-}")"
APP_VERSION="$(val "${APP_VERSION:-}")"
APP_URL="$(val "${APP_URL:-}")" # resources.repositories.app.url
APP_NAME="$(val "${APP_NAME:-}")"

mkdir -p "$REPORT_DIR/sarif"
cd "$APP_DIR"
git rev-parse --git-dir >/dev/null 2>&1 || die "$APP_DIR is not a git checkout of the application repository"

# Identity of an Azure Repos URL: "project/repo" when the URL has the
# .../<project>/_git/<repo> form, otherwise just "repo". URL-decoded, lower-case.
# Comparing the project too matters when several projects have a repo with the
# same name (dev-01 in project A and dev-01 in project B).
repo_id_from_url() {
  local u="${1%/}" repo project=""
  u="${u%.git}"
  repo="${u##*/}"
  if [[ "$u" == */_git/* ]]; then
    project="${u%/_git/*}"
    project="${project##*/}"
  fi
  printf '%b' "${project:+${project//%/\\x}/}${repo//%/\\x}" | tr '[:upper:]' '[:lower:]'
}

same_repo() { # same_repo <id-a> <id-b>: compare project too when both ids have it
  if [[ "$1" == */* && "$2" == */* ]]; then [[ "$1" == "$2" ]]; else [[ "${1##*/}" == "${2##*/}" ]]; fi
}

fetch_branch() {
  git fetch --no-tags --force --quiet origin "+refs/heads/$1:refs/remotes/origin/$1" \
    || die "could not fetch branch '$1' of the application repository (check build service permissions)"
}

APP_REPO="$(repo_id_from_url "${APP_URL:-$(git remote get-url origin)}")"
[[ -n "$APP_NAME" ]] || APP_NAME="${APP_REPO##*/}"

HISTORY_RANGE="none"
BASELINE_SHA="none"

case "$SCAN_MODE" in
# ----------------------------------------------------------------------------
pr)
  [[ "$BUILD_REASON" == "PullRequest" ]] \
    || die "the PR security pipeline must be queued by the Build Validation policy of the application repo (Build.Reason='PullRequest', got '${BUILD_REASON:-<empty>}')"
  [[ -n "$PR_ID" ]] || die "System.PullRequest.PullRequestId is empty"
  [[ -n "$PR_SOURCE_REPO_URI" ]] || die "System.PullRequest.SourceRepositoryURI is empty, cannot verify which repository the PR belongs to"

  # Guard against Build Validation being attached to the wrong repository: we
  # would otherwise scan PR !<id> of *this* repo and report a false PASS.
  PR_REPO="$(repo_id_from_url "$PR_SOURCE_REPO_URI")"
  if ! same_repo "$PR_REPO" "$APP_REPO"; then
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
  HISTORY_RANGE="${BASE_SHA}..${TARGET_SHA}"
  [[ "$DIFF_AWARE" == "true" ]] && BASELINE_SHA="$BASE_SHA"
  SCAN_BRANCH="$SOURCE"
  DESCRIPTION="PR !${PR_ID} ${SOURCE:-?} -> ${TARGET} (merge commit)"
  ;;
# ----------------------------------------------------------------------------
ci)
  if [[ -z "$APP_REF" ]]; then
    # Fallback: derive the branch from the commit the `app` checkout landed on.
    git fetch --no-tags --force --quiet origin "+refs/heads/*:refs/remotes/origin/*" || true
    mapfile -t CANDIDATES < <(git for-each-ref --points-at HEAD --format='%(refname:lstrip=3)' refs/remotes/origin | grep -vx HEAD || true)
    if ((${#CANDIDATES[@]} == 1)); then
      APP_REF="refs/heads/${CANDIDATES[0]}"
    elif printf '%s\n' "${CANDIDATES[@]}" | grep -qx "$DEFAULT_BRANCH"; then
      APP_REF="refs/heads/${DEFAULT_BRANCH}"
    fi
    [[ -n "$APP_REF" ]] \
      || die "cannot tell which branch of the application repo triggered this run (resources.repositories.app.ref is empty and HEAD $(git rev-parse --short HEAD) is not the tip of a single branch). The CI security pipeline must be triggered by the 'app' repository resource, or run manually with the 'app' resource version set to a branch."
    warn "resources.repositories.app.ref is empty - using '${APP_REF#refs/heads/}' (branch whose tip is the checked-out commit)"
  fi
  # A tag or other non-branch ref (e.g. a release build of the app pipeline) is
  # scanned like a feature branch: what is not in the default branch yet.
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
      HISTORY_RANGE="${TARGET_SHA}~1..${TARGET_SHA}"
    fi
    BASELINE_SHA="none" # report the full state of the default branch
  else
    BASE_SHA="$(git merge-base "$TARGET_SHA" "refs/remotes/origin/${DEFAULT_BRANCH}" || true)"
    if [[ -n "$BASE_SHA" ]]; then
      HISTORY_RANGE="${BASE_SHA}..${TARGET_SHA}"
      [[ "$DIFF_AWARE" == "true" ]] && BASELINE_SHA="$BASE_SHA"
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
# Neutralise repo-level suppression files of the enabled tools. They are
# removed in a throw-away local commit (never pushed) so that diff-aware
# scanners still see a clean working tree. The history range above ends at
# TARGET_SHA, so this commit is never part of what is scanned.
# ---------------------------------------------------------------------------
PATHSPECS=()
read -ra TOOLS <<<"$SCAN_TOOLS"
for tool in "${TOOLS[@]}"; do
  env_file="$SEC_DIR/tools/$tool/tool.env"
  [[ -f "$env_file" ]] || die "tool '$tool' is not installed in cicd-security (missing $env_file)"
  files="$(
    # shellcheck disable=SC1090
    source "$env_file"
    printf '%s' "${TOOL_SUPPRESSION_FILES:-}"
  )"
  read -ra names <<<"$files"
  for name in "${names[@]}"; do PATHSPECS+=(":(glob)**/${name}"); done
done
SUPPRESSION_FILES=()
if ((${#PATHSPECS[@]} > 0)); then
  mapfile -t SUPPRESSION_FILES < <(git ls-files -- "${PATHSPECS[@]}")
fi
if ((${#SUPPRESSION_FILES[@]} > 0)); then
  for f in "${SUPPRESSION_FILES[@]}"; do
    warn "ignoring repo-level suppression file '${f}' - request an exception in cicd-security/policies instead"
  done
  git rm --quiet -- "${SUPPRESSION_FILES[@]}"
  git -c user.name="cicd-security pipeline" -c user.email="cicd-security@pipeline.local" \
    commit --quiet --no-verify -m "ci(security): neutralise repo-level suppression files (local only)"
fi

setvar SCAN_TARGET_SHA "$TARGET_SHA"
setvar SCAN_DESCRIPTION "$DESCRIPTION"
setvar SCAN_HISTORY_RANGE "$HISTORY_RANGE"
setvar SCAN_BASELINE_SHA "$BASELINE_SHA"

if [[ "$HISTORY_RANGE" != "none" ]]; then
  HISTORY_SCOPE="commits ${HISTORY_RANGE} ($(git rev-list --count "$HISTORY_RANGE") commit(s))"
else
  HISTORY_SCOPE="full git history"
fi
if [[ "$BASELINE_SHA" == "none" ]]; then
  BASELINE_SCOPE="all tracked files"
else
  BASELINE_SCOPE="new findings only, compared to ${BASELINE_SHA:0:10}"
fi

SUPPRESSIONS_LIST="$(printf '%s\n' "${SUPPRESSION_FILES[@]}")" \
CTX_MODE="$SCAN_MODE" CTX_REPO="$APP_NAME" CTX_BRANCH="$SCAN_BRANCH" CTX_SHA="$TARGET_SHA" \
CTX_DESC="$DESCRIPTION" CTX_HISTORY="$HISTORY_SCOPE" CTX_BASELINE="$BASELINE_SCOPE" CTX_PR="$PR_ID" \
CTX_TOOLS="$SCAN_TOOLS" \
python3 - "$REPORT_DIR/scan-context.json" <<'PY'
import json, os, sys
files = [l for l in os.environ.get("SUPPRESSIONS_LIST", "").splitlines() if l]
ctx = {
    "mode": os.environ["CTX_MODE"],
    "repo_name": os.environ["CTX_REPO"],
    "branch": os.environ["CTX_BRANCH"],
    "target_sha": os.environ["CTX_SHA"],
    "pull_request_id": os.environ["CTX_PR"] or None,
    "description": os.environ["CTX_DESC"],
    "tools": os.environ["CTX_TOOLS"].split(),
    "history_scope": os.environ["CTX_HISTORY"],
    "baseline_scope": os.environ["CTX_BASELINE"],
    "neutralized_files": files,
}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(ctx, fh, indent=2)
PY

log "target     : ${DESCRIPTION}"
log "commit     : ${TARGET_SHA}"
log "tools      : ${SCAN_TOOLS}"
log "history    : ${HISTORY_SCOPE}   (history-based tools, e.g. gitleaks)"
log "baseline   : ${BASELINE_SCOPE}   (diff-aware tools, e.g. semgrep)"
setvar SCAN_PREPARED "true"
