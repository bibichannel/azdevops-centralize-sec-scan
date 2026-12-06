"""Static checks of the Azure Pipelines templates (templates/, modules/, apps/, pipelines/).

Azure DevOps expands templates server-side, so these tests check what can be
checked offline: every file parses, every template reference resolves, the
envelope contract (parameters, stage order, version) and the hardening rules.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
YAML_DIRS = ("templates", "modules", "apps", "pipelines", "examples")
TEMPLATE_EXPR = re.compile(r"\$\{\{.*?\}\}")


def yaml_files():
    for d in YAML_DIRS:
        yield from sorted((ROOT / d).rglob("*.yml"))


def walk(node):
    if isinstance(node, dict):
        yield node
        for k, v in node.items():
            yield from walk(k)
            yield from walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v)


def template_refs(path: Path):
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    for node in walk(data):
        ref = node.get("template") if isinstance(node, dict) else None
        if isinstance(ref, str):
            yield ref


def scripts_of(path: Path):
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    for node in walk(data):
        if isinstance(node, dict):
            for key in ("bash", "script"):
                if isinstance(node.get(key), str):
                    yield node[key]


class TestTemplateFiles(unittest.TestCase):
    def test_all_yaml_parses(self):
        for f in yaml_files():
            with self.subTest(f.relative_to(ROOT).as_posix()):
                yaml.safe_load(f.read_text(encoding="utf-8"))

    def test_template_references_resolve(self):
        for f in yaml_files():
            for ref in template_refs(f):
                if TEMPLATE_EXPR.search(ref):
                    continue
                with self.subTest(file=f.relative_to(ROOT).as_posix(), ref=ref):
                    if ref.endswith("@security"):          # app pipelines -> cicd-security root
                        target = ROOT / ref[: -len("@security")].lstrip("/")
                    elif ref.startswith("/"):              # absolute = root of this repository
                        target = ROOT / ref.lstrip("/")
                    else:
                        target = (f.parent / ref).resolve()
                    if "/errors/" in target.as_posix():
                        self.assertFalse(target.exists(), "errors/ templates must NOT exist (they are error messages)")
                    else:
                        self.assertTrue(target.exists(), f"{ref} -> {target}")

    def test_security_templates_inside_app_stages_use_absolute_paths(self):
        # stages are expanded inside templates/envelope.yml: a relative path would be
        # resolved from templates/ ("File /templates/modules/... not found")
        sys_path = str(ROOT / "scripts")
        import sys
        if sys_path not in sys.path:
            sys.path.insert(0, sys_path)
        import quickstart_azure as qs
        cfg = qs.load_config(ROOT / "quickstart" / "azure-demo.yaml")
        texts = {f.relative_to(ROOT).as_posix(): f.read_text(encoding="utf-8")
                 for f in (ROOT / "examples").rglob("*.yml")}
        texts.update({f"quickstart:{a.name}": qs.app_pipeline(cfg, a) for a in cfg.apps})
        for name, text in texts.items():
            data = yaml.safe_load(text)
            extends = (data.get("extends") or {}).get("template")
            for node in walk(data):
                ref = node.get("template") if isinstance(node, dict) else None
                if isinstance(ref, str) and ref.endswith("@security") and ref != extends:
                    with self.subTest(file=name, ref=ref):
                        self.assertTrue(ref.startswith("/"), "use an absolute path: /" + ref)

    def test_errors_folder_has_no_templates(self):
        self.assertEqual(list((ROOT / "errors").glob("*.yml")), [])

    def test_untrusted_parameters_never_pasted_into_scripts(self):
        # appName / imageRef / imageArtifact come from app pipelines: only env vars or task inputs
        for f in list((ROOT / "modules").rglob("*.yml")) + list((ROOT / "templates").glob("*.yml")):
            for script in scripts_of(f):
                with self.subTest(f.relative_to(ROOT).as_posix()):
                    for name in ("appName", "imageRef", "imageArtifact", "artifactName"):
                        self.assertNotIn(f"parameters.{name}", script)


class TestEnvelope(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / "templates" / "envelope.yml").read_text(encoding="utf-8")
        self.data = yaml.safe_load(self.text)

    def test_contract(self):
        params = {p["name"]: p for p in self.data["parameters"]}
        self.assertEqual(set(params), {"appName", "buildStages", "imageArtifact", "deployStages"})
        self.assertEqual(params["buildStages"]["type"], "stageList")
        self.assertEqual(params["deployStages"]["type"], "stageList")
        self.assertNotIn("default", params["appName"])  # required

    def test_version_matches(self):
        version = (ROOT / "VERSION").read_text().strip()
        for stage in (s for s in self.data["stages"] if isinstance(s, dict) and "stage" in s):
            var = next(v for v in stage["variables"] if v["name"] == "CICD_ENVELOPE_VERSION")
            self.assertEqual(var["value"], version, stage["stage"])
        compliance = yaml.safe_load((ROOT / "policies" / "compliance.yaml").read_text())
        self.assertIn(version, compliance["allowed_envelope_versions"])

    def test_stage_order_and_dependencies(self):
        fixed = [s for s in self.data["stages"] if isinstance(s, dict) and "stage" in s]
        self.assertEqual([s["stage"] for s in fixed], ["security_source", "security_image"])
        self.assertEqual(fixed[0]["dependsOn"], [])
        self.assertEqual(fixed[1]["dependsOn"][0], "security_source")
        # build stages: injected dependency + wrapped condition
        self.assertIn("condition: and(succeeded('security_source'), ${{ coalesce(stage.condition, 'succeeded()') }})", self.text)
        self.assertIn("condition: and(succeeded('security_source'), succeeded('security_image'), "
                      "${{ coalesce(stage.condition, 'succeeded()') }})", self.text)
        self.assertEqual(self.text.count("notIn(pair.key, 'dependsOn', 'condition')"), 2)

    def test_security_pool_is_not_a_parameter(self):
        # the app team cannot move the security jobs to an agent it controls
        self.assertNotIn("pool", {p["name"] for p in self.data["parameters"]})


class TestModules(unittest.TestCase):
    def test_vars_neutralise_injectable_environment(self):
        data = yaml.safe_load((ROOT / "modules" / "vars.yml").read_text())
        names = {v["name"]: v.get("value") for v in data["variables"] if isinstance(v, dict) and "name" in v}
        for var in ("BASH_ENV", "ENV", "LD_PRELOAD", "PYTHONPATH", "DOCKER_HOST", "DOCKER_CONFIG"):
            self.assertEqual(names.get(var), "", var)
        self.assertEqual(names["SCAN_PREPARED"], "false")

    def test_directories_match_checkout_paths(self):
        # Build.SourcesDirectory changes meaning with the number of checkout steps
        names = {v["name"]: v.get("value") for v in
                 yaml.safe_load((ROOT / "modules" / "vars.yml").read_text())["variables"]
                 if isinstance(v, dict) and "name" in v}
        self.assertEqual(names["SEC_DIR"], "$(Pipeline.Workspace)/s/sec")
        self.assertEqual(names["APP_DIR"], "$(Pipeline.Workspace)/s/app")
        for job in ("source-scan-job.yml", "image-scan-job.yml"):
            steps = yaml.safe_load((ROOT / "modules" / job).read_text())["jobs"][0]["steps"]
            paths = {s["path"] for s in steps if isinstance(s, dict) and "checkout" in s}
            with self.subTest(job):
                self.assertIn("s/sec", paths)
                self.assertTrue(paths <= {"s/sec", "s/app"}, paths)
        for f in list((ROOT / "modules").rglob("*.yml")) + list((ROOT / "templates").glob("*.yml")):
            with self.subTest(f.name):
                code = "\n".join(line.split("#", 1)[0] for line in f.read_text().splitlines())
                self.assertNotIn("$(Build.SourcesDirectory)", code)

    def test_resolve_runs_before_any_scan(self):
        for job in ("source-scan-job.yml", "image-scan-job.yml"):
            steps = yaml.safe_load((ROOT / "modules" / job).read_text())["jobs"][0]["steps"]
            refs = [s.get("template") for s in steps if isinstance(s, dict)]
            first_non_checkout = next(s for s in steps if not (isinstance(s, dict) and "checkout" in s))
            with self.subTest(job):
                self.assertEqual(first_non_checkout.get("template"), "steps/resolve.yml")
                self.assertIn("steps/resolve.yml", refs)

    def test_python_setup_works_on_self_hosted_agents(self):
        # UsePythonVersion@0 needs a hand-filled tool cache on self-hosted agents
        for f in list((ROOT / "modules").rglob("*.yml")) + list((ROOT / "pipelines").glob("*.yml")):
            with self.subTest(f.name):
                code = "\n".join(line.split("#", 1)[0] for line in f.read_text().splitlines())
                self.assertNotIn("UsePythonVersion", code)
        resolve = yaml.safe_load((ROOT / "modules" / "steps" / "resolve.yml").read_text())["steps"]
        self.assertEqual(resolve[0], {"template": "python.yml"})
        for f in sorted((ROOT / "pipelines").glob("*.yml")):
            steps = yaml.safe_load(f.read_text())["steps"]
            with self.subTest(f.name):
                self.assertIn("/modules/steps/python.yml", [st.get("template") for st in steps])
        self.assertIn("pip install --isolated", (ROOT / "scripts" / "setup-python.sh").read_text())

    def test_security_jobs_start_from_a_clean_workspace(self):
        for job in ("source-scan-job.yml", "image-scan-job.yml"):
            data = yaml.safe_load((ROOT / "modules" / job).read_text())["jobs"][0]
            self.assertEqual(data["workspace"], {"clean": "all"}, job)

    def test_module_pool_defaults_are_identical(self):
        defaults = []
        for rel in ("modules/source-scan-job.yml", "modules/image-scan-job.yml", "templates/security-scan.yml"):
            params = yaml.safe_load((ROOT / rel).read_text())["parameters"]
            defaults.append(next(x["default"] for x in params if x["name"] == "pool"))
        self.assertTrue(all(d == defaults[0] for d in defaults), defaults)


class TestGeneratedStubs(unittest.TestCase):
    def test_stub_ref_is_allowed_by_compliance(self):
        compliance = yaml.safe_load((ROOT / "policies" / "compliance.yaml").read_text())
        for stub in sorted((ROOT / "apps").glob("*/app-pipeline.yml")):
            with self.subTest(stub.parent.name):
                data = yaml.safe_load(stub.read_text())
                self.assertIn(data["resources"]["repositories"][0]["ref"], compliance["allowed_envelope_refs"])


if __name__ == "__main__":
    unittest.main()
