# Image scanning (no registry needed)

The Security team **does not build images**. The app team builds its image its own way in `buildStages`, saves it as a pipeline artifact with the `save-image` module, and the envelope's `security_image` stage scans that exact artifact.

```
security_source ──► team buildStages ─────────────────────────► security_image ──► deployStages
                      docker build (any way you like)            download artifact
                      modules/steps/save-image.yml               prepare-image-scan.sh (verify sha256)
                        docker save → image.tar                  trivy-image  (OS + language packages + secrets)
                        image-metadata.json (commit, sha256)     sbom.sh image (CycloneDX)
                        publish artifact "image"                 GATE (tools.trivy-image)
```

The deploy stage runs only when `security_image` passes, and should deploy **the exact file that was scanned** (`docker load` the artifact, then push). Guide for app teams: [for-app-teams.md](for-app-teams.md#2-if-you-build-a-container-image).

## Registry configuration

```yaml
defaults:
  image:
    required: false          # apps without an image: the image stage just logs "nothing to scan"
    tools: [trivy-image]     # image scanners (TOOL_TARGET=image)

apps:
  - name: dev-01
    image:
      required: true         # dev-01's pipeline MUST publish an image, otherwise the image stage fails
```

`image.required` is how the Security team says "this app definitely runs as a container": if the team forgets (or deliberately drops) `save-image`/`imageArtifact`, the pipeline cannot deploy. For apps without an image, leave it `false`: the `security_image` stage is still present (so the compliance audit sees it) but only prints a message.

## Thresholds

```yaml
# policies/security-gates.yaml
tools:
  trivy-image:
    enabled: true
    fail_on: [CRITICAL]
    warn_on: [HIGH]
    unfixed_is_warning: true   # CVEs without a fix are only warnings: the team cannot fix them by upgrading
```

Secrets in image layers are always `CRITICAL` (blocking). The scanner set can be changed with the `TRIVY_IMAGE_SCANNERS` setting (default `vuln,secret`).

## Integrity

- `save-image` records `tar_sha256`; `prepare-image-scan.sh` recomputes it and fails on a mismatch (the artifact was replaced after it was saved).
- `image-metadata.json` records the run's commit; if it differs from the commit the image stage is running on, the gate logs a warning.
- `save-image` is an inline script (no extra repo checkout), so it does not change the directory layout of the team's build job.

## SBOM

`scripts/sbom.sh` generates CycloneDX with the pinned Trivy image:
- `sbom/source.cdx.json`: the repo's dependency manifests (source stage, not run for PRs).
- `sbom/image.cdx.json`: every package in the image.

The SBOM is not gated; it is published in the `security-reports-*` artifact. Turn it off for an app with the setting `SBOM: false`.

## What about the security-owned pipelines?

`sec-<app>-pr`, `-full` and `-ci` scan only **source**: they do not know how the team builds its image. Images are scanned only in the app's pipeline (the envelope). If you need periodic image scans (CVEs published after the build), scan the images in the registry with the registry's own tooling (e.g. Defender for Containers) or add a separate pipeline; that is outside the scope of this repo.
