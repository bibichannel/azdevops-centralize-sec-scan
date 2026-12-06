# Required template check

The compliance audit **detects** pipelines that do not use the envelope, but only after the fact. The Required template check **prevents** it up front: a job that uses a protected resource (environment, service connection, agent pool, variable group, secure file, repository) is stopped if the pipeline does not `extends` the right template from the right repo and ref.

With this model, attach the check to:

- **Environments** used for deployment (`dev-01-prod`, `dev-01-dev`, …)
- **Service connections** used to deploy or push images (Azure Resource Manager, Kubernetes, container registry)

The check requires: repository `<security project>/cisd-security`, ref `refs/tags/v2`, path `templates/envelope.yml`.

## Limitations

- The check only has an effect when the pipeline **uses** a protected resource. A pipeline that deploys nothing is not blocked by the check (but is still covered by the PR gate and the compliance audit).
- The check only verifies the template being `extends`-ed, not which stage uses the resource. The envelope itself blocks `deployment` jobs in `buildStages`; a regular job using a service connection in `buildStages` (e.g. pushing an image before the scan) is caught only by the compliance audit. That is why you should attach the check to **environments** and use `deployment` jobs for every deployment step.
- When a new envelope is released (`refs/tags/v3`), the check must accept the new ref too. Add a second required template for v3 during the transition, then remove v2 (see [releasing.md](releasing.md)).

## Option 1: UI

**Pipelines → Environments → `<environment>` → Approvals and checks → + → Required template → +**:

| Field | Value |
|---|---|
| Repository type | Azure Repos |
| Repository | `<security project>/cisd-security` |
| Ref | `refs/tags/v2` |
| Path to required template | `templates/envelope.yml` |

Service connections: **Project settings → Service connections → `<connection>` → … → Approvals and checks**, same steps.

## Option 2: script

```bash
# preview: find the resources and print the check that would be created
AZURE_DEVOPS_EXT_PAT=... python scripts/configure_checks.py --org https://dev.azure.com/<org> \
    --project dev-01 --environment dev-01-prod --environment dev-01-dev --service-connection azure-prod

# apply
... --apply --check-type-id <id>
```

Repo, ref and path come from `security` in `apps/registry.yaml` (change the ref with `--ref`). The script skips resources that already have that exact check.

**`--check-type-id`:** Microsoft does not publish the id of the *Required template* check type in the REST documentation. Create the check once in the UI, then read the id:

```
GET https://dev.azure.com/<org>/<project>/_apis/pipelines/checks/configurations?resourceType=environment&resourceId=<environment id>&$expand=settings&api-version=7.1-preview.1
```

In the result, `value[].type.id` of the check whose `type.name` is `ExtendsCheck` is the id to use. The script does not guess this id.

> The check configurations API is a **preview API**, and the script **has not been run against a real organization**. Run the preview first; after `--apply`, open the UI to confirm the check shows the right repo/ref/path.

## Option 3: Terraform

The `microsoft/azuredevops` provider has the resource `azuredevops_check_required_template`:

```hcl
resource "azuredevops_check_required_template" "envelope_prod" {
  project_id           = data.azuredevops_project.app.id
  target_resource_id   = azuredevops_environment.prod.id
  target_resource_type = "environment"      # or "endpoint" for a service connection

  required_template {
    repository_type = "azuregit"
    repository_name = "<security project>/cisd-security"
    repository_ref  = "refs/tags/v2"
    template_path   = "templates/envelope.yml"
  }
}
```

Check the attribute names against the provider version you use before applying.

## Testing

1. Create a test pipeline that does **not** extend the envelope and deploys to an environment with the check → the deploy stage stops with *Checks failed: Required template*.
2. Run the app's pipeline (extends envelope `refs/tags/v2`) → the check passes.
3. Change the app pipeline's `ref` to `refs/heads/main` → the check fails (and the compliance audit reports it too).
