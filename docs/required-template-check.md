# Required template check

The compliance audit finds pipelines that do not use the envelope, but only after the fact. The Required template check blocks them beforehand.

How it works: you attach the check to a resource you want to protect, for example the environment used for deployment. From then on, whenever a job wants to use that resource, Azure DevOps checks the job's pipeline. If the pipeline does not `extends` the right template, from the right repository and the right version, the job is stopped.

Resources that can carry the check: environments, service connections, agent pools, variable groups, secure files and repositories. In this model, attach the check to:

- The environments used for deployment, for example `dev-01-prod`, `dev-01-dev`.
- The service connections used to deploy or push images, for example connections to Azure Resource Manager, Kubernetes or a container registry.

The check needs three values: the repository `<security project>/cicd-security`, the ref `refs/tags/v2`, and the path `templates/envelope.yml`.

## Limits to know about

- The check only matters when a pipeline uses a protected resource. A pipeline that deploys nothing is not stopped by this check. It is still covered by the PR gate and the compliance audit.
- The check only looks at the template the pipeline `extends`, not at which stage uses the resource. The envelope already blocks `deployment` jobs inside `buildStages`. But an ordinary job in `buildStages` could still use a service connection, for example to push an image before it was scanned. Only the compliance audit finds that case. That is why you should attach the check to environments and use `deployment` jobs for every deployment step.
- When you release a new envelope (`refs/tags/v3`), the check must accept the new version too. During the migration, add a second required template for `v3`. Once every app has moved, remove `v2` (see [releasing.md](releasing.md)).

## Option 1: the UI

Go to **Pipelines → Environments → `<environment>` → Approvals and checks → + → Required template → +**, then fill in:

| Field | Value |
|---|---|
| Repository type | Azure Repos |
| Repository | `<security project>/cicd-security` |
| Ref | `refs/tags/v2` |
| Path to required template | `templates/envelope.yml` |

For a service connection, go to **Project settings → Service connections → `<connection>` → … → Approvals and checks** and do the same.

## Option 2: the script

```bash
# preview: finds the resources and prints the check that would be created
AZURE_DEVOPS_EXT_PAT=... python scripts/configure_checks.py --org https://dev.azure.com/<org> \
    --project dev-01 --environment dev-01-prod --environment dev-01-dev --service-connection azure-prod

# make the changes
... --apply --check-type-id <id>
```

The script takes the repository, ref and path from the `security` block in `apps/registry.yaml`. To use a different ref, add `--ref`. Resources that already have exactly this check are skipped.

About `--check-type-id`: Microsoft does not publish the id of the *Required template* check type in the REST API docs. So create this check once in the UI, then read the id with:

```
GET https://dev.azure.com/<org>/<project>/_apis/pipelines/checks/configurations?resourceType=environment&resourceId=<environment id>&$expand=settings&api-version=7.1-preview.1
```

In the result, find the check whose `type.name` is `ExtendsCheck`. Its `type.id` is the id you need. The script does not guess it.

> This API is a preview API, and the script **has not been run against a real organization**. Run the preview first. After `--apply`, open the UI to make sure the check shows the right repository, ref and path.

## Option 3: Terraform

The `microsoft/azuredevops` provider has the resource `azuredevops_check_required_template`:

```hcl
resource "azuredevops_check_required_template" "envelope_prod" {
  project_id           = data.azuredevops_project.app.id
  target_resource_id   = azuredevops_environment.prod.id
  target_resource_type = "environment"      # or "endpoint" for a service connection

  required_template {
    repository_type = "azuregit"
    repository_name = "<security project>/cicd-security"
    repository_ref  = "refs/tags/v2"
    template_path   = "templates/envelope.yml"
  }
}
```

Attribute names can differ between provider versions. Check them against the version you use before applying.

## Checking that it works

1. Create a test pipeline that does not use the envelope and let it deploy to the protected environment. Correct result: the deploy stage stops with *Checks failed: Required template*.
2. Run the app pipeline, which uses envelope `refs/tags/v2`. Correct result: the check passes.
3. Change the app pipeline's `ref` to `refs/heads/main`. Correct result: the check fails, and the compliance audit also reports it.
