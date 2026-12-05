# errors/

This folder is intentionally EMPTY (apart from this README).

`templates/envelope.yml` validates the stages an app pipeline passes in. When a
rule is broken it inserts a reference to a template under `errors/` that does
not exist, so Azure DevOps stops the run before it starts with an error like:

```
/errors/deployment-jobs-must-be-in-deployStages-not-buildStages.yml (Line: 1, Col: 1): File not found
```

The file name is the error message. Never create files with these names.
