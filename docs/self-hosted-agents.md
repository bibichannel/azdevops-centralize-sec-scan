# Self-hosted agents

By default every security job runs on Microsoft-hosted `ubuntu-latest`. To run on your own agent (e.g. pool `ubuntu`, agent `ubuntu-01`):

```bash
python tasks.py generate                                   # (if needed) current state
python scripts/generate_pipelines.py --set-pool ubuntu     # every security job -> pool "ubuntu"
python scripts/generate_pipelines.py --set-pool ubuntu --pool-demand "Agent.Name -equals ubuntu-01"   # pin one agent
python scripts/generate_pipelines.py --set-pool vmImage:ubuntu-latest                                 # back to hosted
python tasks.py check
```

`--set-pool` changes **one decision** everywhere it has to appear, then regenerates the pipelines:

| File | Why it needs its own copy |
|---|---|
| `apps/registry.yaml` → `defaults.pool` | The source; the security-owned pipelines (`sec-<app>-*`) take it from here |
| `modules/source-scan-job.yml`, `modules/image-scan-job.yml` (default of the `pool` parameter) | The envelope uses this default. Template expressions cannot read the registry at compile time |
| `templates/security-scan.yml` | Default for the security-owned pipelines |
| `pipelines/*.yml` | selftest, compliance audit, generate |

`python tasks.py check` reports an error if these copies drift apart. App teams **cannot** choose the agent for the security jobs: the pool is not an envelope parameter.

For the quickstart, declare it in `quickstart/azure-demo.yaml`:

```yaml
agent:
  pool: ubuntu          # pool name in Organization settings > Agent pools
  name: ubuntu-01       # optional: pin every job to this agent
```

The script checks that the pool and agent exist (on a wrong name it lists the existing pools/agents) and that the agent is online, adds the pool to both projects if missing, and authorizes the pipelines to use the pool (no need to click *Permit*).

## What the agent needs

| Component | Why | Ubuntu |
|---|---|---|
| Docker, with the agent's user in the `docker` group | Every scanner runs in a pinned container | `apt install docker.io && usermod -aG docker <agent-user>`, then restart the agent |
| git ≥ 2.30 | Checkout, computing the commit range | `apt install git` |
| Python ≥ 3.9 **and the venv module** | `scripts/setup-python.sh` creates a virtualenv for each job (`UsePythonVersion@0` is not used, because on self-hosted agents that task needs a manually populated tool cache) | `apt install python3 python3-venv` |
| shellcheck (selftest only) | The selftest ShellCheck step **fails** instead of skipping when it is missing | `apt install shellcheck` |
| bash, coreutils (`sha256sum`), tar | Scripts | preinstalled |
| Outbound network: `ghcr.io`, Docker Hub, `semgrep.dev`, PyPI, the Trivy DB (`ghcr.io/aquasecurity`, `mirror.gcr.io`) | Download scanner images, rules, DBs, PyYAML | proxy/firewall |

After installing tools or adding the user to the `docker` group, **restart the agent service** (`sudo ./svc.sh stop && sudo ./svc.sh start` in the agent directory). The agent scans capabilities and picks up new groups only when it starts. Verify with `sudo -u <agent-user> docker info`, and check Organization settings → Agent pools → `<pool>` → Agents → `<agent>` → Capabilities.

The agent must be **online**, and the pool must be added to every project that has pipelines (Project settings → Agent pools → Add pool), including the app's project when the app lives in another project.

## Differences from hosted agents

- **The workspace persists between runs.** Security jobs set `workspace: clean: all`, so they always start clean (no reuse of old reports or images).
- **One agent = sequential runs.** With one agent, security stages, builds, PR gates and full scans queue one after another. A PR may wait longer.
- **Disk space.** Scanner images and images created by `save-image` stay on the agent. Clean up regularly (`docker system prune -af --filter "until=72h"`, e.g. from cron).
- **The Trivy cache** lives in the job's temp directory, so each job downloads the DB again. For a persistent cache, set the `TRIVY_CACHE_DIR` setting in the registry to a directory **writable only by the agent's user**.

## Security recommendations for production use

On a self-hosted agent, the app's build jobs and the security jobs **share the machine**. App code (controlled by the app team) can leave background processes running, modify the agent user's files, or tag a fake image with the same name as a scanner image. Scanner images are `docker pull`-ed again before every run, but that is not enough to consider the machine clean.

- Use a **dedicated pool for security jobs** (e.g. `security`). App pipelines build on another pool.
- Ideally use **single-use** agents (Azure Virtual Machine Scale Set agents or container agents created fresh for each job).
- Pin scanner images by **digest** (`TOOL_IMAGE=...@sha256:...`) instead of tag.

For a test environment (a single `ubuntu-01` agent), sharing one pool is fine.
