#!/usr/bin/env python3
"""Protect environments and service connections with a Required template check.

A deployment to a protected environment (or a job using a protected service
connection) is then refused unless the pipeline extends
templates/envelope.yml@<security repo> at the pinned release. This closes the
gap the compliance audit can only report after the fact.

    # preview (default): resolves the resources and prints the checks to create
    AZURE_DEVOPS_EXT_PAT=... python scripts/configure_checks.py --org https://dev.azure.com/acme \\
        --project dev-01 --environment dev-01-prod --service-connection azure-prod
    # apply
    ... --apply --check-type-id <id>

--check-type-id: the id of the "Required template" check type. Microsoft does
not document it; read it once from a check created in the UI:
    GET {org}/{project}/_apis/pipelines/checks/configurations?resourceType=environment&resourceId=<env id>&api-version=7.1-preview.1
    -> value[].type.id of the check whose type.name is "ExtendsCheck"
(docs/required-template-check.md). The Terraform provider resource
azuredevops_check_required_template does the same (example in the docs).

NOTE: the checks REST API is a preview API and this script has not been run
against a real organisation yet - preview first, verify in the UI after apply.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compliance_audit as ca  # noqa: E402
import generate_pipelines as gen  # noqa: E402
import security_gate as gate  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CHECKS_API = "7.1-preview.1"
TEMPLATE_PATH = "templates/envelope.yml"


def required_template(security: gen.SecurityRepo, ref: str) -> dict[str, str]:
    return {
        "repositoryType": "git",
        "repositoryName": f"{security.project}/{security.repository}",
        "repositoryRef": ref,
        "templatePath": TEMPLATE_PATH,
    }


def check_body(type_id: str, resource_type: str, resource: dict, template: dict) -> dict[str, Any]:
    return {
        "type": {"id": type_id, "name": "ExtendsCheck"},
        "settings": {"extendsChecks": [template]},
        "resource": {"type": resource_type, "id": str(resource["id"]), "name": resource.get("name")},
        "timeout": 43200,
    }


def has_check(existing: list[dict], template: dict) -> bool:
    for c in existing:
        for t in ((c.get("settings") or {}).get("extendsChecks") or []):
            if all(str(t.get(k, "")).lower() == str(v).lower() for k, v in template.items()):
                return True
    return False


class ChecksApi:
    def __init__(self, rest: ca.RestApi):
        self.rest = rest

    def environment(self, project: str, name: str) -> dict | None:
        envs = self.rest.get(project, "distributedtask/environments", name=name).get("value", [])
        return next((e for e in envs if e.get("name", "").lower() == name.lower()), None)

    def endpoint(self, project: str, name: str) -> dict | None:
        eps = self.rest.get(project, "serviceendpoint/endpoints", endpointNames=name).get("value", [])
        return next((e for e in eps if e.get("name", "").lower() == name.lower()), None)

    def checks(self, project: str, resource_type: str, resource_id: str) -> list[dict]:
        url = self.rest.url(project, "pipelines/checks/configurations",
                            {"resourceType": resource_type, "resourceId": resource_id, "$expand": "settings"},
                            api_version=CHECKS_API)
        return self.rest._call("GET", url).get("value", [])

    def create(self, project: str, body: dict) -> dict:
        url = self.rest.url(project, "pipelines/checks/configurations", api_version=CHECKS_API)
        return self.rest._call("POST", url, body)


def configure(api, project: str, environments: list[str], connections: list[str], template: dict,
              apply: bool, type_id: str | None, out=print) -> int:
    problems = 0
    targets = [("environment", n, api.environment) for n in environments] + \
              [("endpoint", n, api.endpoint) for n in connections]
    for resource_type, name, lookup in targets:
        resource = lookup(project, name)
        label = f"{'environment' if resource_type == 'environment' else 'service connection'} '{name}'"
        if not resource:
            out(f"# {label}: NOT FOUND in project {project}")
            problems += 1
            continue
        if has_check(api.checks(project, resource_type, str(resource["id"])), template):
            out(f"# {label}: required template check already present")
            continue
        body = check_body(type_id or "<check-type-id>", resource_type, resource, template)
        out(f"# {label} (id {resource['id']}): {'creating' if apply else 'would create'} required template check")
        out(json.dumps(body, indent=2))
        if apply:
            created = api.create(project, body)
            out(f"#   created check {created.get('id')}")
    return 1 if problems else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--org", required=True)
    ap.add_argument("--project", required=True, help="project of the environments / service connections")
    ap.add_argument("--environment", action="append", default=[], help="environment name (repeatable)")
    ap.add_argument("--service-connection", action="append", default=[], help="service connection name (repeatable)")
    ap.add_argument("--ref", help="required envelope ref (default: registry security.envelope_ref)")
    ap.add_argument("--registry", type=Path, default=ROOT / "apps" / "registry.yaml")
    ap.add_argument("--check-type-id", help="id of the Required template check type (see above); needed with --apply")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args(argv)
    if not args.environment and not args.service_connection:
        ap.error("give at least one --environment or --service-connection")
    if args.apply and not args.check_type_id:
        ap.error("--apply needs --check-type-id (read it from a check created once in the UI, see --help)")

    registry = gen.load_registry(args.registry, gate.discover_tools(ROOT / "tools"))
    template = required_template(registry.security, args.ref or registry.security.envelope_ref)
    print(f"# Required template: {template['repositoryName']}@{template['repositoryRef']}:{template['templatePath']}"
          f" - {'APPLY' if args.apply else 'PREVIEW'}")
    api = ChecksApi(ca.make_api(args.org))
    return configure(api, args.project, args.environment, args.service_connection, template,
                     args.apply, args.check_type_id)


if __name__ == "__main__":
    sys.exit(main())
