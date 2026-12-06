# Security gate smoke test

The code here is **intentionally vulnerable**. Use it to confirm the pipeline really blocks merges. **Do not merge** these files into dev-01's `main`.

| File | Issue | Tool | Expected result |
|---|---|---|---|
| `requirements.txt` | `PyYAML==5.3` (CVE-2020-14343, CRITICAL) | Trivy | blocking |
| `app.py` | `subprocess.run(..., shell=True)` with user input | Semgrep (`p/python`) | blocking (ERROR) |
| `app.py` | `eval()` on dynamic input | Semgrep (rule `cicd.python.eval-exec-on-dynamic-input`) | blocking |
| `app.py` | `requests.get` without a timeout | Semgrep (rule `cicd.python.requests-without-timeout`) | warning |
| `.semgrepignore` | tries to turn Semgrep off | prepare-target | ignored, with a warning |
| fake secret (generated, see below) | GitHub PAT-shaped token | Gitleaks | blocking |

## Usage

```bash
# in a clone of dev-01
git checkout dev && git checkout -b test/security-gate
cp -r <cicd-security>/examples/dev-01-smoke/. smoke/
# create a FAKE secret with the right format (never use a real token):
python3 -c "import secrets,string; print('GITHUB_TOKEN = \"ghp_' + ''.join(secrets.choice(string.ascii_letters+string.digits) for _ in range(36)) + '\"')" > smoke/settings.py
git add smoke && git commit -m "test: security gate smoke test"
git push -u origin test/security-gate
```

Then create a PR from `test/security-gate` into `main`. The *Security gate* policy must **fail** and the Complete button must be locked. If dev-01 already uses the envelope (`examples/dev-01-pipeline/`), the app pipeline's run on this branch also fails at stage **Security - source** and does not build. When you are done, abandon the PR and delete the branch.

The `Dockerfile` intentionally uses an old base image: build it in the app pipeline and publish it with `save-image`, and the **Security - image** stage must fail.

`.semgrepignore` files (at any directory level) are ignored by the pipeline. The run summary must include the section *Repository-level suppression files were ignored*.
