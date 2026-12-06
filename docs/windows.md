# Working with cicd-security on Windows

The repo does not need `make`. Every task runs through `tasks.py` with Python:

| Instead of | On Windows (PowerShell / cmd) | On macOS / Linux |
|---|---|---|
| `make generate` | `py tasks.py generate` | `python3 tasks.py generate` |
| `make check` | `py tasks.py check` | `python3 tasks.py check` |
| `make test` | `py tasks.py test` | `python3 tasks.py test` |

If your machine uses `python` instead of the `py` launcher, just replace `py` with `python`.

## Option 1: Python on your machine (recommended)

You need only **Python ≥ 3.9** and the **PyYAML** library. No admin rights required:

1. **Install Python** in one of these ways, depending on company policy:
   - Company Portal / Software Center (if IT provides it).
   - Microsoft Store: "Python 3.12". This installs for the current user only, no admin needed.
   - `winget install Python.Python.3.12 --scope user`.
   - Or the installer from python.org, choosing *Install for current user only*.
2. **Install PyYAML** for the current user:
   ```powershell
   py -m pip install --user -r scripts/requirements.txt
   # behind a corporate proxy:
   py -m pip install --user -r scripts/requirements.txt --proxy http://<proxy>:<port>
   ```
3. **Run:**
   ```powershell
   py tasks.py generate
   py tasks.py check
   ```

On Windows, `py tasks.py test` runs the gate and generator tests. Tests that need bash and git (simulating a Linux agent) skip themselves. They still run in full in the `selftest` pipeline on Azure.

## Option 2: Python cannot be installed, run the generator on Azure

1. Create the pipeline `cicd-security-generate` from `/pipelines/generate.yml`. This is needed only once.
2. Edit `apps/registry.yaml` on a branch (you can edit it directly in the Azure Repos or GitHub web UI), then push.
3. Run `cicd-security-generate` manually on that branch.
4. Download the `generated-apps` artifact. Copy its `apps/` and `modules/generated/` directories over the repo, or run `git apply generated.patch`.
5. Commit and push. The `selftest` pipeline confirms everything is in sync.

This pipeline does not push code, so the build service does not need write access to cicd-security.

## Notes when committing from Windows

- **Line endings:** the repo's `.gitattributes` forces every file to **LF**. If a `.sh` or `tool.env` file is saved with CRLF, bash on the Linux agent reports `$'\r': command not found`. Use VS Code or an editor that honours `.gitattributes` and `.editorconfig`. If you already committed a CRLF file, run `git add --renormalize .` and commit again.
- **Execute permission:** Windows has no `+x` bit. The pipeline always calls scripts as `bash "<file>.sh"`, so scripts added from Windows still run.
- **Onboarding:** `scripts/onboard_azure.py` runs on Windows if the Azure CLI (`az`) is installed. If `az` cannot be installed, follow the manual steps in [setup-azure-devops.md](setup-azure-devops.md).
- **Compliance audit / Required template check:** `scripts/compliance_audit.py` and `scripts/configure_checks.py` need only Python + PyYAML (no `az`). In PowerShell: `$env:AZURE_DEVOPS_EXT_PAT = "<PAT>"; py scripts\compliance_audit.py --org https://dev.azure.com/<org>`.
