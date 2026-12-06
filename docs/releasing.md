# Releasing a new envelope version

App pipelines use the envelope by tag, for example `ref: refs/tags/v2`, not by the `main` branch. There are two reasons:

- When the Security team changes code on `main`, app pipelines are not affected right away. A mistake in the change cannot break every team's pipeline at once.
- The checks (Required template check, compliance audit) know exactly which versions are allowed.

## What follows the tag and what applies right away

| Change | When it reaches an app |
|---|---|
| `templates/`, `modules/`, `scripts/`, `tools/` (the scanning logic, scanner images and configuration) | When the app moves to the new tag |
| `apps/registry.yaml`, `policies/` (scanners on or off, settings, blocking levels, exceptions, kill switches) | On the next run after the merge into `main` |
| `apps/<app>/security-*.yml` (the Security team's pipelines) | Right after the merge into `main` |

How the system does this: the security job takes the cicd-security code at the exact tag the app uses. Then `scripts/load-config.sh` fetches two more things from `main`: `apps/registry.yaml` and the `policies/` folder. The `CICD_CONFIG_REF` variable decides where settings are read from. That is why a new exception or kill switch takes effect right away, without waiting for teams to change their tag.

Three consequences to keep in mind:

- Do not change the structure of the settings files without a new release. Each settings file has a `version` field. If a file on `main` has a `version` an older envelope does not understand, `resolve_app.py` uses the settings that came with that older version and writes a warning, instead of breaking every pipeline. The catch is that new exceptions and kill switches then do not apply to apps still on the old tag.
- Only turn on a new scanner for apps on a version that includes it. If the settings on `main` turn on a scanner the app's tag does not have, the security job fails with `unknown tool`.
- If the job cannot read `main` (usually a missing permission), it uses the settings that came with the tag and writes a warning.

## Steps to release a new version

1. Open a PR into `main`. It must pass `selftest` and get 2 approvals from the Security team (see [setup-azure-devops.md](setup-azure-devops.md#6-protect-cicd-security-itself)).
2. Bump the version in the `VERSION` file and in `CICD_ENVELOPE_VERSION` in `templates/envelope.yml`. A test checks that the two match.
3. Try it with one app first. Create a temporary pipeline with `ref: refs/heads/<branch>`, or create a trial tag such as `v3-rc1`.
4. Create the tag: `git tag v3 && git push origin v3`. Only the Security team may create tags (**Repos → cicd-security → Security → Create tag**).
5. Add the new version to `policies/compliance.yaml`: `allowed_envelope_refs: [refs/tags/v2, refs/tags/v3]` and `allowed_envelope_versions: ["2.0.0", "3.0.0"]`.
6. Add a second required template pointing to `refs/tags/v3` on the environments and service connections.
7. Change `security.envelope_ref` in the registry, then run `python tasks.py generate` so new starter files point to `v3`. Tell the teams to change their `ref` to `v3`.
8. When the migration period is over, remove `v2` from `policies/compliance.yaml` and from the Required template check. The compliance audit lists the apps still on `v2`.

## Urgent fixes

If something breaks every app's pipeline:

- If the problem is in a scanner, for example false positives everywhere or a broken image: use a kill switch ([security-gates.md](security-gates.md#5-kill-switch)). No release needed.
- If the problem is in a template or script: fix it on `main`, then move the current tag to the fixed commit (`git tag -f v2 <commit> && git push -f origin v2`). Say so clearly in the PR. Moving a tag does not change past runs, but every new run uses the fix.
