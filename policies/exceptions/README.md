# Per-app exceptions

`policies/exceptions/<app>.yaml` has the same schema as `policies/exceptions.yaml`, but every entry in it **automatically applies only to the app `<app>`**: the `repos:` field is ignored. With many apps, each team's exceptions live in their own file, which makes review easier and avoids conflicts.

Exceptions shared by several apps go in `policies/exceptions.yaml`, using `repos: [...]` to limit their scope.
