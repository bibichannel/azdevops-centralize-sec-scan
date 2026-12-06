# Working with cicd-security on Windows

The repository does not need `make`. Every command runs through `tasks.py` with Python:

| On Linux with make | On Windows (PowerShell or cmd) | On macOS or Linux |
|---|---|---|
| `make generate` | `py tasks.py generate` | `python3 tasks.py generate` |
| `make check` | `py tasks.py check` | `python3 tasks.py check` |
| `make test` | `py tasks.py test` | `python3 tasks.py test` |

If your machine uses `python` instead of `py`, just replace `py` with `python`.

## Option 1: install Python on your machine (recommended)

You only need Python 3.9 or later and the PyYAML library. No admin rights needed.

1. Install Python in one of these ways, depending on your company's policy:
   - Through Company Portal or Software Center, if IT provides it.
   - From the Microsoft Store, search for "Python 3.12". This installs it for your user only, no admin needed.
   - With `winget install Python.Python.3.12 --scope user`.
   - With the installer from python.org, choosing *Install for current user only*.
2. Install PyYAML for your user:
   ```powershell
   py -m pip install --user -r scripts/requirements.txt
   # if the company network goes through a proxy:
   py -m pip install --user -r scripts/requirements.txt --proxy http://<proxy>:<port>
   ```
3. Try it:
   ```powershell
   py tasks.py generate
   py tasks.py check
   ```

On Windows, `py tasks.py test` runs the gate and generator tests. Tests that need bash and git (to imitate a Linux agent) skip themselves. They still run in full in the `selftest` pipeline on Azure.

## Option 2: you cannot install Python, so generate the files on Azure

1. Create the `cicd-security-generate` pipeline from `/pipelines/generate.yml`. You only do this once.
2. Edit `apps/registry.yaml` on a separate branch. You can edit it directly on the Azure Repos or GitHub website. Then push.
3. Run `cicd-security-generate` by hand on that branch.
4. Download the `generated-apps` artifact. Copy the `apps/` and `modules/generated/` folders from it over the repository, or run `git apply generated.patch`.
5. Commit and push. The `selftest` pipeline confirms every file matches.

This pipeline does not push code, so the build service does not need write access to cicd-security.

## Things to watch when committing from Windows

- Line endings: Windows uses CRLF and Linux uses LF. The repository's `.gitattributes` forces every file to LF. If a `.sh` or `tool.env` file is saved with CRLF, bash on the Linux agent fails with `$'\r': command not found`. Use VS Code or an editor that respects `.gitattributes` and `.editorconfig`. If you already committed a CRLF file, run `git add --renormalize .` and commit again.
- Execute permission: Windows has no `+x` permission like Linux. Pipelines always run scripts as `bash "<file>.sh"`, so scripts added from Windows still run.
- Registering apps: `scripts/onboard_azure.py` runs on Windows if the Azure CLI (`az`) is installed. If you cannot install `az`, follow the manual steps in [setup-azure-devops.md](setup-azure-devops.md).
- Compliance audit and Required template check: `scripts/compliance_audit.py` and `scripts/configure_checks.py` only need Python and PyYAML, not `az`. In PowerShell: `$env:AZURE_DEVOPS_EXT_PAT = "<PAT>"; py scripts\compliance_audit.py --org https://dev.azure.com/<org>`.
