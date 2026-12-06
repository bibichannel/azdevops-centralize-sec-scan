# Container image scanning (no registry needed)

This page describes how a container image is scanned before it is deployed.

The Security team does not build images for app teams. Each app team builds its image its own way, in its own build stages. Then they save the image to a file with the `save-image` module. The envelope's `security_image` stage scans exactly that file.

```
security_source ──► team buildStages ─────────────────────────► security_image ──► deployStages
                      docker build (any way you like)            download the artifact
                      modules/steps/save-image.yml               prepare-image-scan.sh (sha256 check)
                        docker save → image.tar                  trivy-image (OS packages, libraries, secrets)
                        image-metadata.json (commit, sha256)     sbom.sh image (CycloneDX)
                        publish artifact "image"                 GATE (tools.trivy-image)
```

The deploy stages only run when `security_image` passes. When deploying, the team should use the exact image file that was scanned: download the artifact, `docker load`, then push to the registry. The guide for app teams is in [for-app-teams.md](for-app-teams.md#2-if-you-build-a-container-image).

## Registry settings

```yaml
defaults:
  image:
    required: false          # app without an image: the image stage only prints "nothing to scan"
    tools: [trivy-image]     # image scanner

apps:
  - name: dev-01
    image:
      required: true         # dev-01's pipeline MUST publish an image, otherwise the image stage fails
```

`image.required: true` means the Security team knows this app runs in a container. If the app team forgets to add `save-image` or `imageArtifact`, or leaves them out on purpose, the pipeline cannot deploy.

For an app without an image, leave it `false`. The `security_image` stage still appears in the pipeline, so the compliance audit can see it, but it only prints a message.

## Blocking levels

```yaml
# policies/security-gates.yaml
tools:
  trivy-image:
    enabled: true
    fail_on: [CRITICAL]
    warn_on: [HIGH]
    unfixed_is_warning: true   # a vulnerability without a fix is only a warning
```

`unfixed_is_warning: true` is there for a reason: if a vulnerability has no fix yet, the app team cannot fix it by upgrading. Blocking in that case would only leave the team stuck.

A secret inside the image always counts as `CRITICAL` and always blocks. To change what Trivy looks for, use the `TRIVY_IMAGE_SCANNERS` setting (the default is `vuln,secret`, meaning vulnerabilities and secrets).

## Making sure the right file is scanned

- `save-image` records the sha256 hash of the image file (`tar_sha256`). Before scanning, `prepare-image-scan.sh` computes it again. If the two hashes differ, the file was swapped after it was saved, and the scan fails.
- `image-metadata.json` records the commit of the run. If it differs from the commit the image stage is running for, the gate writes a warning.
- `save-image` is a script written directly in the step and does not check out any extra repository. So it does not change the folder layout of the team's build job.

## SBOM

An SBOM is a list of every component in the code or the image. When a new vulnerability is announced, you look it up to find which apps are affected. `scripts/sbom.sh` produces the SBOM in CycloneDX format with Trivy:

- `sbom/source.cdx.json`: the libraries the code declares. It is produced in the source stage, but not for PR runs.
- `sbom/image.cdx.json`: every package in the image.

The SBOM never blocks the pipeline. It is saved in the `security-reports-*` artifact. To turn it off for an app, set `SBOM: false`.

## What about the Security-owned pipelines?

The `sec-<app>-pr`, `-full` and `-ci` pipelines only scan the code. They do not know how the app team builds its image, so they do not scan images. Images are only scanned in the app's own pipeline, through the envelope.

An image that was already built can turn out to have a new vulnerability weeks later. To catch those, use your container registry's scanning (for example Defender for Containers) or a separate pipeline. That is outside the scope of this repository.
