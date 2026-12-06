# Releasing the envelope

App pipelines pin the envelope by **tag** (`ref: refs/tags/v2`), not by `main`. That way a change on `main` of cicd-security cannot break every team's pipeline at once, and the checks know exactly which versions are allowed.

## What follows the tag, what applies immediately

| Change | When it applies to apps |
|---|---|
| `templates/`, `modules/`, `scripts/`, `tools/` (scan logic, scanner images and configuration) | When the app moves to the new tag |
| `apps/registry.yaml`, `policies/` (tools on/off, settings, thresholds, exceptions, kill switches) | **On the next run** after merging into `main` |
| `apps/<app>/security-*.yml` (security-owned pipelines) | Right after merging into `main` |

How it works: the security job checks out cicd-security at the tag the app pins (code), then `scripts/load-config.sh` fetches **only** `apps/registry.yaml` and `policies/` from `main` (variable `CICD_CONFIG_REF`). That way a new exception or kill switch takes effect immediately, without waiting for teams to change their tag.

Consequences to keep in mind:
- **Do not change the configuration schema without a new release.** If `registry.yaml` or `security-gates.yaml` on `main` has a `version` an old release does not understand, `resolve_app.py` uses the configuration shipped with that release (with a warning) instead of breaking every pipeline. New exceptions/switches then do not apply to apps still on the old tag.
- **Only enable a new tool for apps on a release that has that tool.** If the configuration on `main` enables a tool the app's tag does not have, the security job fails (fail closed, message `unknown tool`).
- If the job cannot fetch `main` (missing permission), it uses the tag's configuration and logs a warning.

## Releasing a new version

1. PR into `main` → `selftest` passes → **2 reviewers** from the Security team approve (branch policy, see [setup-azure-devops.md](setup-azure-devops.md#6-protect-cicd-security-itself)).
2. Bump `VERSION` and `CICD_ENVELOPE_VERSION` in `templates/envelope.yml` (a test checks that the two match).
3. Try it with one app: create a temporary pipeline pointing to `ref: refs/heads/<branch>` or a trial tag `v3-rc1`.
4. Create the tag: `git tag v3 && git push origin v3`. Only the Security team may create tags (**Repos → cicd-security → Security → Create tag**).
5. Add to `policies/compliance.yaml`: `allowed_envelope_refs: [refs/tags/v2, refs/tags/v3]`, `allowed_envelope_versions: ["2.0.0", "3.0.0"]`.
6. Add a second required template (`refs/tags/v3`) to the environments / service connections.
7. Update `security.envelope_ref` in the registry → `python tasks.py generate` so new starters point to `v3`; tell the teams to change their `ref`.
8. When the transition period ends: remove `v2` from compliance and from the Required template check. The compliance audit lists the apps still on `v2`.

## Emergency fixes

A bug that breaks every app's pipeline:
- If the problem is in a scanner (mass false positives, broken image): use a **kill switch** ([security-gates.md](security-gates.md#5-kill-switch)); no release needed.
- If the problem is in a template/script: fix it on `main`, then move the current tag (`git tag -f v2 <commit> && git push -f origin v2`). Say so clearly in the PR. Moving the tag does not change the history of old runs, but new runs use the fix.
