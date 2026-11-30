#!/usr/bin/env python3
"""Stand-in for the `docker` CLI used by the integration tests.

`docker pull` succeeds. `docker run` records its arguments (JSON lines in
$FAKE_DOCKER_LOG) and writes plausible empty reports to the host paths behind
the container paths given on the command line, so the scan scripts and the gate
can be exercised end-to-end without Docker or network access.
"""
import json
import os
import sys
from pathlib import Path


def log_call(record):
    with open(os.environ["FAKE_DOCKER_LOG"], "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def main(argv):
    if not argv or argv[0] == "pull":
        return 0
    if argv[0] == "build":
        log_call({"command": "build", "args": argv[1:]})
        return int(os.environ.get("FAKE_DOCKER_BUILD_EXIT", "0"))
    if argv[0] == "save":
        log_call({"command": "save", "args": argv[1:]})
        out = argv[argv.index("--output") + 1]
        Path(out).write_bytes(b"fake image tarball\n" * 64)
        return 0
    if argv[:2] == ["image", "inspect"]:
        print("sha256:" + "ab" * 32)
        return 0
    assert argv[0] == "run", argv
    args = argv[1:]
    mounts, entrypoint, i = {}, None, 0
    while i < len(args):
        a = args[i]
        if a in ("-v", "--volume"):
            host, container = args[i + 1].split(":")[:2]
            mounts[container] = host
            i += 2
        elif a == "--entrypoint":
            entrypoint = args[i + 1]
            i += 2
        elif a in ("-e", "-w", "--user", "--workdir"):
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            break
    image, tool_args = args[i], args[i + 1:]

    with open(os.environ["FAKE_DOCKER_LOG"], "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"entrypoint": entrypoint, "image": image, "args": tool_args, "mounts": mounts}) + "\n")

    def host(path):
        for container, h in sorted(mounts.items(), key=lambda kv: -len(kv[0])):
            if path == container or path.startswith(container + "/"):
                return Path(h + path[len(container):])
        raise SystemExit(f"fake docker: {path} is not mounted")

    def value(flag):
        for j, a in enumerate(tool_args):
            if a == flag:
                return tool_args[j + 1]
            if a.startswith(flag + "="):
                return a.split("=", 1)[1]
        return None

    if entrypoint == "gitleaks":
        host(value("--report-path")).write_text(os.environ.get("FAKE_GITLEAKS_OUTPUT", "[]"))
    elif entrypoint == "semgrep":
        host(value("--json-output")).write_text(json.dumps({"results": [], "errors": []}))
        host(value("--sarif-output")).write_text('{"runs": []}')
    elif entrypoint == "trivy":
        out = host(value("--output"))
        if tool_args[0] == "fs":
            out.write_text(json.dumps({"Results": []}))
        elif tool_args[0] == "image":
            assert host(value("--input")).exists(), "image tarball must be mounted"
            out.write_text(os.environ.get("FAKE_TRIVY_IMAGE_OUTPUT", json.dumps({"Results": []})))
        else:
            out.write_text('{"runs": []}')
    elif entrypoint == "checkov":
        out_dir = host(value("--output-file-path"))
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "results_sarif.sarif").write_text(
            os.environ.get("FAKE_SARIF_OUTPUT", json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "checkov"}}, "results": []}]}))
        )
    return int(os.environ.get("FAKE_DOCKER_EXIT", "0"))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
