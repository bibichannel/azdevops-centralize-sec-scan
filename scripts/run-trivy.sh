#!/usr/bin/env bash
# Dependency (SCA) scanning with Trivy in filesystem mode. Findings never fail
# this step: the exit code only reflects scanner errors.
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

require_env APP_DIR SEC_DIR REPORT_DIR TRIVY_IMAGE
trap 'write_status $? trivy' EXIT
mkdir -p "$REPORT_DIR/sarif"
rm -f "$REPORT_DIR/trivy.json" "$REPORT_DIR/sarif/trivy.sarif"

# Trivy only sees dependencies declared in a manifest / lock file. Without one
# it reports "0 vulnerabilities", which would be a false PASS.
mapfile -t MANIFESTS < <(cd "$APP_DIR" && git ls-files -- \
  ':(glob)**/requirements*.txt' ':(glob)**/poetry.lock' ':(glob)**/Pipfile.lock' \
  ':(glob)**/uv.lock' ':(glob)**/pyproject.toml' ':(glob)**/setup.py')
if ((${#MANIFESTS[@]} == 0)); then
  msg="no Python dependency manifest found (requirements*.txt, poetry.lock, Pipfile.lock, uv.lock, pyproject.toml)"
  if [[ "${TRIVY_REQUIRE_MANIFEST:-true}" == "true" ]]; then
    die "${msg} - dependency scan cannot run"
  fi
  warn "$msg"
else
  log "trivy: dependency manifests: ${MANIFESTS[*]}"
fi

CACHE_DIR="${TRIVY_CACHE_DIR:-${AGENT_TEMPDIRECTORY:-/tmp}/trivy-cache}"
mkdir -p "$CACHE_DIR"

docker_pull "$TRIVY_IMAGE"
trivy() {
  docker_run \
    -v "${APP_DIR}:/src:ro" \
    -v "${SEC_DIR}/configs:/cfg:ro" \
    -v "${REPORT_DIR}:/reports" \
    -v "${CACHE_DIR}:/cache" \
    --entrypoint trivy \
    "$TRIVY_IMAGE" "$@"
}

trivy fs \
  --config /cfg/trivy/trivy.yaml \
  --ignorefile /cfg/trivy/.trivyignore \
  --cache-dir /cache \
  --scanners vuln \
  --format json \
  --output /reports/trivy.json \
  --exit-code 0 \
  /src

[[ -f "$REPORT_DIR/trivy.json" ]] || die "trivy did not write a report"

# SARIF for the "Scans" tab - derived from the JSON, no second scan.
trivy convert --format sarif --output /reports/sarif/trivy.sarif /reports/trivy.json \
  || warn "trivy: SARIF conversion failed (gate is not affected)"
log "trivy: report written to trivy.json"
