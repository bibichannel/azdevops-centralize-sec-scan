#!/usr/bin/env python3
"""Task runner for cicd-security - works on Windows, macOS and Linux (no `make` needed).

    python tasks.py generate   # apps/registry.yaml -> apps/<app>/security-{pr,ci,full}.yml
    python tasks.py check      # validate registry, tools, policies, exceptions; fail if generated files are stale
    python tasks.py validate   # validate tools + global policy + global exceptions only
    python tasks.py test       # unit/integration tests (shell-based tests are skipped on Windows)
    python tasks.py lint       # shellcheck (skipped when shellcheck is not installed)
    python tasks.py all        # check + test + lint

On Windows use the Python launcher:  py tasks.py generate
Requirements: Python >= 3.9 and PyYAML (py -m pip install --user -r scripts/requirements.txt)
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = sys.executable


def _require_pyyaml() -> None:
    try:
        import yaml  # noqa: F401
    except ImportError:
        launcher = "py" if sys.platform == "win32" else "python3"
        sys.exit(
            "PyYAML is not installed for this Python.\n"
            f"Install it with:  {launcher} -m pip install --user -r scripts/requirements.txt\n"
            "(behind a corporate proxy add:  --proxy http://<proxy>:<port>)"
        )


def _run(args: list[str]) -> int:
    return subprocess.run(args, cwd=ROOT).returncode


def generate() -> int:
    _require_pyyaml()
    return _run([PY, "scripts/generate_pipelines.py"])


def check() -> int:
    _require_pyyaml()
    return _run([PY, "scripts/generate_pipelines.py", "--check"])


def validate() -> int:
    _require_pyyaml()
    return _run([PY, "scripts/security_gate.py", "--policy", "policies/security-gates.yaml",
                 "--exceptions", "policies/exceptions.yaml", "--tools-dir", "tools", "--validate-only"])


def test() -> int:
    _require_pyyaml()
    if sys.platform == "win32" or not shutil.which("bash") or not shutil.which("git"):
        print("NOTE: bash/git integration tests are skipped on this machine; they run in the selftest pipeline.")
    return _run([PY, "-m", "unittest", "discover", "-s", "tests", "-v"])


def lint() -> int:
    shellcheck = shutil.which("shellcheck")
    if not shellcheck:
        if os.environ.get("TF_BUILD", "").lower() == "true":
            # never skip silently in the selftest pipeline (self-hosted agents: apt install shellcheck)
            print("##vso[task.logissue type=error]shellcheck is not installed on this agent (apt install shellcheck)")
            return 1
        print("shellcheck not installed - skipped (it runs in the selftest pipeline).")
        return 0
    scripts = sorted(str(p.relative_to(ROOT)) for p in [*ROOT.glob("scripts/*.sh"), *ROOT.glob("tools/*/run.sh")])
    return _run([shellcheck, "-x", *scripts])


def all_tasks() -> int:
    for task in (check, test, lint):
        code = task()
        if code:
            return code
    return 0


TASKS = {"generate": generate, "check": check, "validate": validate, "test": test, "lint": lint, "all": all_tasks}


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in TASKS:
        print(__doc__)
        return 2
    if sys.version_info < (3, 9):
        sys.exit(f"Python >= 3.9 is required (found {sys.version.split()[0]})")
    return TASKS[sys.argv[1]]()


if __name__ == "__main__":
    sys.exit(main())
