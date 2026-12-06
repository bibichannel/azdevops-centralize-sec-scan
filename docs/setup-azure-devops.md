# Azure DevOps setup, step by step

This page is for the person rolling the system out for the whole company. It goes through every step on Azure DevOps. If you only want a quick try, use [quickstart.md](quickstart.md).

It assumes you have one Azure DevOps organization. The cicd-security repository and the app repositories can live in the same project or in different projects (see section 10).

Follow this order:

1. Put the cicd-security repository on Azure Repos (section 1).
2. Declare the apps in the registry (section 2).
3. Protect the cicd-security repository (section 6). Do this early so nobody can change the repository while you set things up.
4. Register each app: create pipelines, grant permissions, set branch policies (sections 3 to 5).
5. Set up the app pipelines (section 7).
6. Attach the Required template check (section 8).
7. Set up the compliance audit (section 9).
8. Test everything (section 11).

## 1. Put cicd-security on Azure Repos

```bash
git remote add origin https://dev.azure.com/<org>/<project>/_git/cicd-security
git push -u origin main
git tag v2 && git push origin v2          # first envelope version (see releasing.md)
```

- The default branch must be `main`. The Security team's pipelines and the settings (registry, policies, kill switches) are always read from this branch.
- App pipelines use the envelope by tag (`refs/tags/v2`), not by branch.

## 2. Declare the apps in the registry

Open `apps/registry.yaml` and edit:

- `security.project`: the project that holds the cicd-security repository.
- `defaults.project`: the default project of the apps.
- The `apps` list. For each app, choose `pipeline: envelope` if the team already has its own pipeline, or `pipeline: managed` if not. Set `image.required` if the app must have a container image.

Then run:

```bash
python tasks.py generate   # generates apps/<app>/security-*.yml, apps/<app>/app-pipeline.yml, modules/generated/
python tasks.py check
```

Commit the generated files too. Do not edit files in `apps/<app>/` and `modules/generated/` by hand, because the next `generate` overwrites them.

## 3. Create the Security pipelines and branch policies

There are two ways.

The first is the script. It needs the `az` CLI and the `azure-devops` extension.

```bash
python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-01 \
    --pipeline-reviewers security-team@<company>              # preview
python scripts/onboard_azure.py ... --apply                     # make the changes
```

The script creates:

- The `sec-<app>-pr` pipeline, set as Build Validation on the app's main branch.
- The `sec-<app>-full` pipeline.
- The `sec-<app>-ci` pipeline, only for `managed` apps.
- A required reviewer on `/azure-pipelines.yml`, only for `envelope` apps.

The end of the output lists what you still have to do by hand.

The second way is by hand. Go to **Pipelines → New pipeline → Azure Repos Git → cicd-security → Existing Azure Pipelines YAML file**. Put the pipeline in the folder `\security\<app>`. Choose **Save**, not Run.

| Pipeline | File | Which project | When needed |
|---|---|---|---|
| `sec-<app>-pr` | `/apps/<app>/security-pr.yml` | The app's project | Every app |
| `sec-<app>-full` | `/apps/<app>/security-full.yml` | The cicd-security project | Every app |
| `sec-<app>-ci` | `/apps/<app>/security-ci.yml` | The cicd-security project | Apps with `pipeline: managed` |

You also create these once, in the cicd-security project:

- `cicd-security-selftest` from `/pipelines/selftest.yml`.
- `cicd-security-compliance` from `/pipelines/compliance-audit.yml`.
- `cicd-security-generate` from `/pipelines/generate.yml`, only if needed (see [windows.md](windows.md)).

## 4. Permissions

Each project has a build service account that runs its pipelines. That account needs read access to the right repositories:

| Account | Permission | What for |
|---|---|---|
| `<app project> Build Service (<org>)` | **Read** on the `cicd-security` repository | The app pipeline downloads the envelope and modules. The security jobs read settings from `main`. `sec-<app>-pr` reads its YAML |
| `<app project> Build Service (<org>)` | **Read** on the app repository | Check out the code (usually already granted) |
| `<security project> Build Service (<org>)` | **Read** on the app repository | `sec-<app>-full` and `-ci` check out the app's code |
| `<security project> Build Service (<org>)` | Read code, View builds, View build pipeline (and maybe Queue builds) on the audited projects | Compliance audit ([compliance.md](compliance.md)) |

Some notes:

- Keep *Limit job authorization scope* turned on. It limits a pipeline to its own project. Grant access explicitly as in the table when needed.
- Reading a repository in another project needs one more permission. Read on the repository is not enough. The account also needs *View project-level information* on the project that holds the repository, otherwise git reports `TF401019 ... does not exist or you do not have permissions`. The simple way is to add `<project that holds the pipeline> Build Service (<org>)` to the **Readers** group of the other project. The tighter way, which `quickstart_azure.py` uses, is to grant only *View project-level information* and Read on that one repository.
- If *Limit job authorization scope* is off, pipelines run as `Project Collection Build Service (<org>)`. Grant the permissions to that account instead of the project's build service.
- On its first run, every pipeline stops with *"This pipeline needs permission to access a resource"*. Click **View → Permit**. The Security pipelines need permission to use the app repository. The app pipeline needs permission to use the `cicd-security` repository. For `sec-<app>-pr`, permit it on the first run started by a PR, or add the pipeline under **Project settings → Repositories → <repo> → Security → Pipeline permissions**.
- Keep *Protect access to repositories in YAML pipelines* turned on.

## 5. Branch policies on the app's main branch

The script in section 3 already creates two policies. To do it by hand, go to **Repos → Branches → `main` → Branch policies**:

- Under **Build Validation**, click **+**. Choose the `sec-<app>-pr` pipeline, Trigger **Automatic**, Policy requirement **Required**, Build expiration **Immediately when main is updated**, Display name `Security gate`.
- Under **Automatically included reviewers**, click **+** (only for `envelope` apps). Choose the Security group, **Required**, Path filter `/azure-pipelines.yml`, message "Pipeline changes need Security team approval".
- Also worth turning on: a minimum number of reviewers, and limits on merge types.

After this, nobody can push straight to `main`. Every change goes through a PR and through *Security gate*.

## 6. Protect cicd-security itself

The cicd-security repository decides everything. If anyone outside the Security team can change it, every other control is pointless. Do the following:

1. Set branch policies on `main`:
   - At least 2 reviewers. The person who pushed cannot approve their own change. Reset votes when new code is pushed.
   - Automatically add the *Security Team* group as a required reviewer for the whole repository.
   - Set `cicd-security-selftest` as required Build Validation. It blocks problems such as: a badly written registry or policy, an exception longer than 90 days, a kill switch longer than 30 days, a scanner without a policy, generated files that are out of date, templates pointing to files that do not exist, failing tests.
2. Repository permissions: developers only get **Read**. Only the Security team gets Contribute, **Create tag** and **Force push**. Force push is needed to move a tag for an urgent fix (see [releasing.md](releasing.md)).
3. Pipeline permissions: on the `\security` folder (in every project that has Security pipelines), set *Edit build pipeline*, *Delete build pipeline* and *Administer build permissions* to **Deny** for every group outside the Security team. The reason: someone who can edit a pipeline can switch it to run a YAML file from their own repository.
4. If you use several branches, apply the policies to every branch (`*`). Then nobody can point a pipeline at a branch that was not reviewed.

## 7. App pipelines

1. Send `apps/<app>/app-pipeline.yml` to the app team. They save it as `azure-pipelines.yml` at the root of their repository and replace the sample build and deploy steps ([for-app-teams.md](for-app-teams.md)).
2. Create a pipeline from that file in the app's project. The app team can do it, or use the `az pipelines create` command that `onboard_azure.py` prints.
3. On the first run, click **Permit** for the `cicd-security` repository.
4. A `pipeline: managed` app has no pipeline of its own yet, so `sec-<app>-ci` scans each push instead. Once the team has a pipeline: change the app to `envelope` in the registry, run `generate`, register it again, then delete `sec-<app>-ci`.

## 8. Required template check

Attach this check to the environments and service connections used for deployment. The full guide is in [required-template-check.md](required-template-check.md).

## 9. Compliance audit

Create the `cicd-security-compliance` pipeline, grant permissions as in section 4, then edit `policies/compliance.yaml` (the projects to check and the repositories to skip). The full guide is in [compliance.md](compliance.md).

## 10. When the app repository is in a different project from cicd-security

Example: cicd-security is in the project `Security`, and the app `dev-02` is in the project `Shop`. The pipelines go here:

| Pipeline | Project | Why |
|---|---|---|
| The app pipeline (`azure-pipelines.yml`) | **Shop** | It belongs to the app team |
| `sec-dev-02-pr` | **Shop** | Build Validation can only pick a pipeline in the same project as the repository. The YAML file is still read from `Security/cicd-security` |
| `sec-dev-02-full` (and `-ci`) | **Security** | Schedules and repository triggers work across projects in the same organization |

```
Project Security                                   Project Shop
┌──────────────────────────────────┐               ┌──────────────────────────────────────────┐
│ repo cicd-security               │◄── envelope ──│ repo dev-02                              │
│   templates, modules (tag v2)    │    + config   │   azure-pipelines.yml (extends envelope) │
│   registry, policies (main)      │◄── YAML ──────│ pipeline \security\dev-02\sec-dev-02-pr  │
│ pipelines \security\dev-02\      │               │ main: Build Validation ──► -pr           │
│   sec-dev-02-full ── checkout ───┼──────────────►│       Required reviewer on the YAML file │
└──────────────────────────────────┘               └──────────────────────────────────────────┘
```

Configuration steps:

1. In the registry, set `project: Shop` for the app. The `security` block in the starter file already says `Security/cicd-security`.
2. `onboard_azure.py` puts each pipeline in the right project. To create the `-pr` pipeline by hand: in project `Shop` → New pipeline → Azure Repos Git → choose project `Security` → `cicd-security` → `/apps/dev-02/security-pr.yml`.
3. Grant read access both ways. `Security Build Service` can read `Shop/dev-02`. `Shop Build Service` can read `Security/cicd-security` and `Shop/dev-02`.
4. Set the branch policies on `Shop/dev-02`. This needs Project Administrator rights in `Shop`.
5. Lock *Edit build pipeline* on the `\security` folder of project `Shop`.

A Project Administrator of `Shop` can always delete branch policies. This setup protects against developers, not against that project's admins. If a policy disappears, the compliance audit reports it. Keep the admin group small and watch the Auditing log.

`resolve_app.py` and `prepare-target.sh` compare both the project name and the repository name. So two repositories with the same name in two projects, such as `Security/dev-01` and `Shop/dev-01`, are not confused with each other.

## 11. Test everything

After setup, try these cases one by one to make sure every control works:

1. PR gate: use the code in `examples/dev-01-smoke/` (see the README there). Open a PR into `main`. Correct result: *Security gate* fails and the **Complete** button is locked.
2. Envelope: push the problematic sample code to a branch with a trigger. Correct result: the **Security - source** stage fails and the build stage does not run, even with `condition: always()`.
3. Image: use `examples/dev-01-pipeline/azure-pipelines.yml` and the sample's `Dockerfile`. Correct result: **Security - image** fails because of the old base image, and the deploy stage does not run.
4. Envelope rules: add a `deployment` job to `buildStages`. Correct result: the pipeline cannot start (`errors/...yml: File not found`).
5. App name check: change `appName` to another app's name. Correct result: the `resolve` step fails.
6. Required template check: let a pipeline that does not use the envelope deploy to a protected environment. Correct result: it is blocked.
7. Compliance audit: on a test branch, change `ref` to `refs/heads/main`, then run the audit with `--app`. Correct result: the audit reports a `pipeline-file` error.
8. Kill switch: add an `audit` switch for the sample app, valid for 1 day, merge it into `main` and run again. Correct result: the gate passes and shows *Kill switches in effect*. Then remove the switch.

## 12. Agents

- By default the security jobs run on Microsoft's machines (`ubuntu-latest`).
- To use your own machines (self-hosted), run `python scripts/generate_pipelines.py --set-pool <pool>`. This moves every security job to that pool. App teams cannot change the pool of the security jobs. Agent requirements and recommendations (a separate pool, single-use agents) are in [self-hosted-agents.md](self-hosted-agents.md).
