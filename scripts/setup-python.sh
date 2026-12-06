#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# Python for the security jobs, on Microsoft-hosted AND self-hosted agents.
#
# UsePythonVersion@0 only works on self-hosted agents whose tool cache was
# populated by hand, so this script picks a Python >= 3.9 that is already on
# the agent (tool cache first, then python3.x on PATH), creates a fresh
# virtual environment in the agent's temp directory, installs
# scripts/requirements.txt into it and puts it first on PATH for the
# following steps of the job.
#
# Self-hosted agent needs: python3 (>= 3.9) with the venv module
# (Ubuntu: apt install python3 python3-venv) and access to PyPI.
# -----------------------------------------------------------------------------
set -euo pipefail
# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

require_env SEC_DIR

# Why a candidate cannot be used ("" = usable): too old, or no venv/ensurepip
# (Debian/Ubuntu ship them in the separate python3-venv package).
problem() {
  "$1" - <<'PY' 2>/dev/null || echo "cannot run"
import sys
if sys.version_info < (3, 9):
    print("version %d.%d < 3.9" % sys.version_info[:2])
else:
    try:
        import venv, ensurepip  # noqa: F401
    except ImportError as exc:
        print("%d.%d, %s" % (sys.version_info[0], sys.version_info[1], exc))
PY
}

candidates=()
tools="$(val "${AGENT_TOOLSDIRECTORY:-}")"
if [[ -n "$tools" && -d "$tools/Python" ]]; then
  for p in "$tools"/Python/3.*/x64/bin/python3; do
    [[ -x "$p" ]] && candidates=("$p" "${candidates[@]}")   # newest last in glob order -> first here
  done
fi
for name in python3.13 python3.12 python3.11 python3.10 python3.9 python3; do
  if command -v "$name" >/dev/null 2>&1; then
    candidates+=("$(command -v "$name")")
  fi
done

PY=""
rejected=()
for c in "${candidates[@]}"; do
  why="$(problem "$c")"
  if [[ -z "$why" ]]; then
    PY="$c"
    break
  fi
  rejected+=("$c ($why)")
done
if [[ -z "$PY" ]]; then
  found="none on PATH"
  if ((${#rejected[@]})); then
    found="$(printf '%s; ' "${rejected[@]}")"
  fi
  die "no usable Python >= 3.9 with venv on this agent - found: ${found} - Ubuntu/Debian: sudo apt install python3-venv (docs/self-hosted-agents.md)"
fi

base="$(val "${AGENT_TEMPDIRECTORY:-}")"
VENV="${base:-${TMPDIR:-/tmp}}/cicd-venv"
rm -rf "$VENV"
"$PY" -m venv "$VENV" || die "creating a virtual environment with $PY failed - install python3-venv"
# --isolated: ignore PIP_* variables / pip.conf a calling pipeline could set
"$VENV/bin/python" -m pip install --isolated --disable-pip-version-check --quiet --only-binary=:all: \
  -r "$SEC_DIR/scripts/requirements.txt"

if in_azure; then
  echo "##vso[task.prependpath]$VENV/bin"
fi
log "python: $("$VENV/bin/python" --version 2>&1) in $VENV (from $PY)"
