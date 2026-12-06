# Per-app policy overrides

`policies/repos/<app>.yaml` (where `<app>` is the `name` in `apps/registry.yaml`) is merged over `policies/security-gates.yaml` for that app only. Only 3 sections can be overridden: `enforcement`, `tools.<tool>.*` and `max_annotations`. The exception rules (maximum validity, mandatory fingerprint) always apply to every app.

Example: onboard a legacy repo in audit mode for the first 2 weeks.

```yaml
version: 1
enforcement:
  pr: audit
  ci: audit
tools:
  trivy:
    unfixed_is_warning: true
```

Overrides are shown in the summary of every run (the *Policy override* line).
