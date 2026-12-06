"""Tests for scripts/configure_checks.py (Required template check)."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import configure_checks as cc  # noqa: E402
import generate_pipelines as gen  # noqa: E402

TEMPLATE = cc.required_template(gen.SecurityRepo("Sec", "cicd-security", "refs/tags/v2"), "refs/tags/v2")


class FakeChecksApi:
    def __init__(self):
        self.envs = {"prod": {"id": 5, "name": "prod"}, "dev": {"id": 6, "name": "dev"}}
        self.eps = {"azure-prod": {"id": "e-1", "name": "azure-prod"}}
        self.existing = {"6": [{"settings": {"extendsChecks": [dict(TEMPLATE)]}}]}
        self.created = []

    def environment(self, project, name):
        return self.envs.get(name)

    def endpoint(self, project, name):
        return self.eps.get(name)

    def checks(self, project, resource_type, resource_id):
        return self.existing.get(resource_id, [])

    def create(self, project, body):
        self.created.append(body)
        return {"id": 99}


class TestConfigureChecks(unittest.TestCase):
    def run_configure(self, apply=False, envs=("prod", "dev"), eps=("azure-prod",)):
        self.api, self.out = FakeChecksApi(), []
        code = cc.configure(self.api, "Proj", list(envs), list(eps), TEMPLATE, apply, "type-id" if apply else None,
                            out=self.out.append)
        return code

    def test_preview_creates_nothing(self):
        self.assertEqual(self.run_configure(), 0)
        self.assertEqual(self.api.created, [])
        text = "\n".join(self.out)
        self.assertIn("environment 'prod' (id 5): would create", text)
        self.assertIn("environment 'dev': required template check already present", text)
        self.assertIn('"templatePath": "templates/envelope.yml"', text)
        self.assertIn('"repositoryName": "Sec/cicd-security"', text)

    def test_apply(self):
        self.assertEqual(self.run_configure(apply=True), 0)
        self.assertEqual([b["resource"]["id"] for b in self.api.created], ["5", "e-1"])
        self.assertEqual(self.api.created[1]["resource"]["type"], "endpoint")
        self.assertEqual(self.api.created[0]["type"]["id"], "type-id")

    def test_missing_resource(self):
        self.assertEqual(self.run_configure(envs=("nope",), eps=()), 1)

    def test_apply_requires_type_id(self):
        with self.assertRaises(SystemExit):
            cc.main(["--org", "https://x", "--project", "P", "--environment", "prod", "--apply"])


if __name__ == "__main__":
    unittest.main()
