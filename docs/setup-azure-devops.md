# Step-by-step Azure DevOps setup

Assumption: one Azure DevOps organization. cicd-security and the apps can be in the same project or in different projects (section 10).

Order: push the repo (1) → declare the apps (2) → protect cicd-security (6) → onboard each app (3–5) → app pipelines (7) → Required template check (8) → compliance audit (9) → testing (11).

## 1. Push cicd-security to Azure Repos

```bash
git remote add origin https://dev.azure.com/<org>/<project>/_git/cicd-security
git push -u origin main
git tag v2 && git push origin v2          # first envelope release (docs/releasing.md)
```

- The default branch **must be `main`**. The security-owned pipelines and the configuration (registry, policies, switches) are always read from `main`.
- App pipelines pin the envelope by tag (`refs/tags/v2`).

## 2. Declare the apps in the registry

Edit `apps/registry.yaml`: `security.project` (the project holding cicd-security), `defaults.project`, the `apps` list (each app `pipeline: envelope` or `managed`, `image.required`). Then:

```bash
python tasks.py generate   # apps/<app>/security-*.yml, apps/<app>/app-pipeline.yml, modules/generated/
python tasks.py check
```

Commit the generated files too. Do not edit files in `apps/<app>/` and `modules/generated/` by hand.

## 3. Create the security-owned pipelines + branch policies

**Option 1 — script** (requires the `az` CLI + the `azure-devops` extension):

```bash
python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-01 \
    --pipeline-reviewers security-team@<company>              # preview
python scripts/onboard_azure.py ... --apply                     # execute
```

The script creates `sec-<app>-pr` (+ Build Validation), `sec-<app>-full`, `sec-<app>-ci` (`managed` apps only), and a required reviewer on `/azure-pipelines.yml` (`envelope` apps). The output ends with a list of remaining manual steps.

**Option 2 — manually:** **Pipelines → New pipeline → Azure Repos Git → cicd-security → Existing Azure Pipelines YAML file**, put it in the folder `\security\<app>`, choose **Save** (not Run):

| Pipeline | File | Project | When |
|---|---|---|---|
| `sec-<app>-pr` | `/apps/<app>/security-pr.yml` | **the app's project** | every app |
| `sec-<app>-full` | `/apps/<app>/security-full.yml` | the cicd-security project | every app |
| `sec-<app>-ci` | `/apps/<app>/security-ci.yml` | the cicd-security project | `pipeline: managed` |

Once only (in the cicd-security project): `cicd-security-selftest` (`/pipelines/selftest.yml`), `cicd-security-compliance` (`/pipelines/compliance-audit.yml`), and if needed `cicd-security-generate` (`/pipelines/generate.yml`, see [windows.md](windows.md)).

## 4. Permissions

| Identity | Permission | For |
|---|---|---|
| `<app project> Build Service (<org>)` | **Read** on the `cicd-security` repo | The app pipeline loads the envelope + modules; security jobs fetch the configuration from `main`; `sec-<app>-pr` reads its YAML |
| `<app project> Build Service (<org>)` | **Read** on the app repo | Checkout (usually already granted) |
| `<security project> Build Service (<org>)` | **Read** on the app repo | `sec-<app>-full` / `-ci` check out the app code |
| `<security project> Build Service (<org>)` | Read code, View builds, View build pipeline (+ possibly Queue builds) on the audited projects | Compliance audit ([compliance.md](compliance.md)) |

- Keep **Limit job authorization scope** **on**; grant permissions explicitly as in the table above.
- **Cross-project:** Read on the repo is **not enough**. The identity also needs *View project-level information* on the project holding the repo, otherwise git reports `TF401019 ... does not exist or you do not have permissions`. The simple way: add `<pipeline project> Build Service (<org>)` to the **Readers** group of the other project. The narrower way (what `quickstart_azure.py` does): grant only *View project-level information* + Read on that specific repo.
- If *Limit job authorization scope* is **off**, jobs run as `Project Collection Build Service (<org>)`: grant the permissions to that identity instead of the project build service.
- **Permit:** on the first run, each pipeline stops at *"This pipeline needs permission to access a resource"*. Click **View → Permit** (the app repo for the security pipelines; the `cicd-security` repo for the app pipeline). For `sec-<app>-pr`, permit from the first PR-triggered run, or add the pipeline under **Project settings → Repositories → <repo> → Security → Pipeline permissions**.
- Keep *Protect access to repositories in YAML pipelines* on.

## 5. Branch policies on the app's default branch

The script in section 3 creates two policies. Manually: **Repos → Branches → `main` → Branch policies**:

- **Build Validation → +**: pipeline `sec-<app>-pr`, Trigger **Automatic**, **Required**, Build expiration **Immediately when main is updated**, display name `Security gate`.
- **Automatically included reviewers → +** (`envelope` apps): the Security group, **Required**, *Path filter* `/azure-pipelines.yml`, message "Pipeline changes need Security team approval".
- Also recommended: minimum reviewers, limit merge types.

Nobody can push directly to `main` any more; every change goes through a PR and through the *Security gate*.

## 6. Protect cicd-security itself

If others can change cicd-security, every layer above is meaningless.

1. **Branch policy on `main`:**
   - **Minimum number of reviewers: 2**, pushers cannot approve their own changes, reset votes on new pushes.
   - Automatically included reviewers: the *Security Team* group (Required) for the whole repo.
   - Build Validation `cicd-security-selftest` (Required): blocks an invalid registry/policy, exceptions > 90 days, switches > 30 days, tools without a policy, out-of-sync generated files, templates referencing missing files, failing tests.
2. **Repo permissions:** developers have only **Read**. Only the Security team has Contribute, **Create tag** and **Force push** (moving tags, see [releasing.md](releasing.md)).
3. **Pipeline permissions:** on the folder `\security` (in **every** project with security pipelines), set *Edit build pipeline*, *Delete build pipeline*, *Administer build permissions* = **Deny** for non-Security groups. Someone who can edit a pipeline can point its YAML path at their own repo.
4. Apply the policies to every branch (`*`) if you use several branches, so nobody can point a pipeline at an unreviewed branch.

## 7. App pipelines (envelope)

1. Send the team the file `apps/<app>/app-pipeline.yml`. The team puts it at the repo root as `azure-pipelines.yml` and replaces the build/deploy part ([for-app-teams.md](for-app-teams.md)).
2. Create a pipeline from that file in the app's project (the team does it, or use the `az pipelines create` command printed by `onboard_azure.py`).
3. First run: **Permit** the `cicd-security` repo.
4. Apps with `pipeline: managed` (no pipeline of their own yet) use `sec-<app>-ci` instead. When the team has a pipeline: switch to `envelope`, generate, onboard again, delete `sec-<app>-ci`.

## 8. Required template check

Attach it to the environments / service connections used for deployment: [required-template-check.md](required-template-check.md).

## 9. Compliance audit

Create the pipeline `cicd-security-compliance`, grant permissions (section 4), edit `policies/compliance.yaml` (project list, ignored repos): [compliance.md](compliance.md).

## 10. App repos in a different project from cicd-security

Example: cicd-security in project `Security`, `dev-02` in project `Shop`.

| Pipeline | Project | Reason |
|---|---|---|
| the app pipeline (`azure-pipelines.yml`) | **Shop** | Owned by the app team |
| `sec-dev-02-pr` | **Shop** | Build Validation can only select pipelines in the same project as the repo. The YAML is still read from `Security/cicd-security` |
| `sec-dev-02-full` (`-ci`) | **Security** | Schedules / resource triggers work across projects in the same organization |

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

Configuration:
1. Registry: `project: Shop` for the app. The `security` resource in the starter already says `Security/cicd-security`.
2. `onboard_azure.py` puts each pipeline in the right project; manually, for `-pr`: project `Shop` → New pipeline → Azure Repos Git → select project `Security` → `cicd-security` → `/apps/dev-02/security-pr.yml`.
3. Cross-project read access **in both directions**: `Security Build Service` reads `Shop/dev-02`; `Shop Build Service` reads `Security/cicd-security` (and `Shop/dev-02`).
4. Branch policies on `Shop/dev-02` require Project Administrator rights on `Shop`.
5. Lock *Edit build pipeline* on the `\security` folder of project `Shop`.

A Project Administrator of `Shop` can always delete branch policies. This mechanism protects against developers, not against that project's admins; the compliance audit reports when a policy disappears. Limit the number of admins and monitor the Auditing log.

`resolve_app.py` and `prepare-target.sh` compare both **project and repo name**, so `Security/dev-01` and `Shop/dev-01` are never confused.

## 11. End-to-end testing

1. **PR gate:** use `examples/dev-01-smoke/` (see its README). Create a PR into `main` → *Security gate* fails and the **Complete** button is locked.
2. **Envelope:** push the smoke code to a branch with a trigger → stage **Security - source** fails, the build stage **does not run** (even with `condition: always()`).
3. **Image:** with `examples/dev-01-pipeline/azure-pipelines.yml` and the smoke test's `Dockerfile` → **Security - image** fails because of the old base image, the deploy stage does not run.
4. **Envelope rules:** add a `deployment` job to `buildStages` → the run cannot start (`errors/...yml: File not found`).
5. **Identity:** change `appName` to another app → `resolve` fails.
6. **Required template check:** a pipeline that does not extend the envelope deploys to a protected environment → blocked.
7. **Compliance audit:** change `ref` to `refs/heads/main` on a test branch, then run the audit with `--app` → reports `pipeline-file`.
8. **Kill switch:** add an `audit` switch for the smoke app (1-day expiry), merge → re-run → the gate passes with a *Kill switches in effect* section. Remove the switch.

## 12. Agents

- Default: Microsoft-hosted `ubuntu-latest`.
- Self-hosted: `python scripts/generate_pipelines.py --set-pool <pool>` moves **every** security job to that pool. App teams cannot change the pool of the security jobs. Agent requirements and recommendations (dedicated pool, single-use agents): [self-hosted-agents.md](self-hosted-agents.md).
