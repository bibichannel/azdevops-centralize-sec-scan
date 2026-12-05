#!/usr/bin/env bash
# Shared helpers for the cisd-security scan scripts. Source it, do not execute it.

in_azure() { [[ "${TF_BUILD:-}" == "True" || "${TF_BUILD:-}" == "true" ]]; }

# Drop PATH entries that point into the application checkout (or are relative):
# files there are controlled by the app repository, and a PATH injected by the
# calling pipeline must not make our scripts run its `git`, `docker` or `python`.
sanitize_path() {
  local entry out="" app="${APP_DIR:-}" IFS=:
  for entry in $PATH; do
    [[ -z "$entry" || "$entry" != /* ]] && continue
    [[ -n "$app" && ( "$entry" == "$app" || "$entry" == "$app"/* ) ]] && continue
    out="${out:+$out:}$entry"
  done
  PATH="$out"
  export PATH
}
sanitize_path

log() { echo "[security] $*"; }

warn() {
  if in_azure; then echo "##vso[task.logissue type=warning][security] $*"; else echo "WARNING: $*" >&2; fi
}

die() {
  if in_azure; then echo "##vso[task.logissue type=error][security] $*"; else echo "ERROR: $*" >&2; fi
  exit 1
}

# Azure leaves an undefined macro such as $(resources.repositories.app.ref) as
# literal text. Treat that as "not set".
val() {
  local v="${1:-}"
  # A literal "$(" prefix is exactly what we look for (not an expansion):
  # shellcheck disable=SC2016
  [[ "$v" == '$('* ]] && v=""
  printf '%s' "$v"
}

# Set a variable for the following steps of this job and, as an output
# variable (<step name>.<NAME>), for later jobs / stages. Also recorded in
# $SCAN_ENV_FILE for local tests.
setvar() {
  local name="$1" value="$2"
  export "$name=$value"
  if in_azure; then
    echo "##vso[task.setvariable variable=${name}]${value}"
    echo "##vso[task.setvariable variable=${name};isOutput=true]${value}"
  fi
  if [[ -n "${SCAN_ENV_FILE:-}" ]]; then printf '%s=%s\n' "$name" "$value" >>"$SCAN_ENV_FILE"; fi
}

require_env() {
  local name
  for name in "$@"; do
    [[ -n "${!name:-}" ]] || die "required variable ${name} is not set"
  done
}

# Record the scanner exit code for the gate (fail closed if missing / non-zero).
# Usage: trap 'write_status $? gitleaks' EXIT
write_status() {
  local code="$1" tool="$2"
  mkdir -p "$REPORT_DIR"
  echo "$code" >"$REPORT_DIR/${tool}.status"
}

docker_pull() {
  local image="$1" attempt
  for attempt in 1 2 3; do
    if docker pull --quiet "$image" >/dev/null; then return 0; fi
    warn "docker pull ${image} failed (attempt ${attempt}/3)"
    sleep $((attempt * 10))
  done
  die "could not pull ${image}"
}

# Run a container as the agent user so reports are owned by the agent and git
# does not complain about "dubious ownership" of the mounted repository.
docker_run() {
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp "$@"
}

# Load the scan settings resolved from apps/registry.yaml by
# scripts/resolve_app.py. The file assigns EVERY knob a plugin may read
# (registry value or empty = plugin default), so variables injected by the
# calling pipeline are overwritten. Mandatory on Azure, optional locally.
load_scan_settings() {
  local file
  file="$(val "${CISD_SETTINGS_FILE:-}")"
  if [[ -z "$file" ]]; then
    if in_azure; then die "CISD_SETTINGS_FILE is not set - the resolve step (modules/steps/resolve.yml) must run first"; fi
    return 0
  fi
  [[ -f "$file" ]] || die "scan settings file not found: $file"
  set -a
  # shellcheck disable=SC1090
  source "$file"
  set +a
}
