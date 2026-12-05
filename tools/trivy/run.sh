#!/usr/bin/env bash
# Trivy - dependency scanning (filesystem mode). Called by scripts/run-tool.sh.
#
# Settings (apps/registry.yaml -> settings):
#   TRIVY_REQUIRE_MANIFEST   fail when no dependency manifest is found (default true)
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$SEC_DIR/scripts/common.sh"
TOOL="${TOOL:?TOOL is set by scripts/run-tool.sh}"
require_env APP_DIR

# Trivy only sees dependencies declared in a manifest / lock file. Without one
# it reports "0 vulnerabilities", which would be a false PASS.
mapfile -t MANIFESTS < <(cd "$APP_DIR" && git ls-files -- \
  ':(glob)**/requirements*.txt' ':(glob)**/poetry.lock' ':(glob)**/Pipfile.lock' \
  ':(glob)**/uv.lock' ':(glob)**/pyproject.toml' ':(glob)**/setup.py' \
  ':(glob)**/package-lock.json' ':(glob)**/yarn.lock' ':(glob)**/pnpm-lock.yaml' \
  ':(glob)**/go.mod' ':(glob)**/pom.xml' ':(glob)**/build.gradle' ':(glob)**/build.gradle.kts' \
  ':(glob)**/gradle.lockfile' ':(glob)**/packages.lock.json' ':(glob)**/*.csproj' \
  ':(glob)**/Gemfile.lock' ':(glob)**/composer.lock' ':(glob)**/Cargo.lock')
if ((${#MANIFESTS[@]} == 0)); then
  msg="no dependency manifest / lock file found (requirements*.txt, poetry.lock, package-lock.json, go.mod, pom.xml, ...)"
  if [[ "${TRIVY_REQUIRE_MANIFEST:-true}" == "true" ]]; then
    die "${msg} - dependency scan cannot run"
  fi
  warn "$msg"
else
  log "trivy: dependency manifests: ${MANIFESTS[*]}"
fi

CACHE_DIR="${TRIVY_CACHE_DIR:-${AGENT_TEMPDIRECTORY:-/tmp}/trivy-cache}"
mkdir -p "$CACHE_DIR"

trivy() {
  docker_run \
    -v "${APP_DIR}:/src:ro" \
    -v "${TOOL_DIR}:/cfg:ro" \
    -v "${REPORT_DIR}:/reports" \
    -v "${CACHE_DIR}:/cache" \
    --entrypoint trivy \
    "$TOOL_IMAGE" "$@"
}

trivy fs \
  --config /cfg/trivy.yaml \
  --ignorefile /cfg/.trivyignore \
  --cache-dir /cache \
  --scanners vuln \
  --format json \
  --output "/reports/${TOOL}.json" \
  --exit-code 0 \
  /src

# SARIF for the "Scans" tab - derived from the JSON, no second scan.
trivy convert --format sarif --output "/reports/sarif/${TOOL}.sarif" "/reports/${TOOL}.json" \
  || warn "trivy: SARIF conversion failed (gate is not affected)"
