# Running on your own agent machines (self-hosted)

By default, every security job runs on a virtual machine Microsoft provides (`ubuntu-latest`). This page shows how to move them to your own agent, for example the pool `ubuntu` with the agent `ubuntu-01`.

## Move the security jobs to your pool

```bash
python tasks.py generate                                   # (if needed) regenerate files from the current state
python scripts/generate_pipelines.py --set-pool ubuntu     # every security job runs on the "ubuntu" pool
python scripts/generate_pipelines.py --set-pool ubuntu --pool-demand "Agent.Name -equals ubuntu-01"   # only run on the ubuntu-01 agent
python scripts/generate_pipelines.py --set-pool vmImage:ubuntu-latest                                 # go back to Microsoft's machines
python tasks.py check
```

The pool name has to be written in several files, because Azure reads each of them at a different moment. `--set-pool` changes all of them at once, then regenerates the pipelines:

| File | Why the pool name has to be here |
|---|---|
| `apps/registry.yaml`, `defaults.pool` | This is the source. The Security team's pipelines (`sec-<app>-*`) take the pool from here |
| `modules/source-scan-job.yml`, `modules/image-scan-job.yml` (default of the `pool` parameter) | The envelope uses this default. Templates cannot read the registry file while Azure builds the pipeline, so it has to be written in |
| `templates/security-scan.yml` | Default for the Security team's pipelines |
| `pipelines/*.yml` | The selftest, compliance audit and generate pipelines |

If these places disagree, `python tasks.py check` reports an error. App teams cannot choose the agent for the security jobs, because the envelope has no pool parameter.

For the quickstart, declare the agent in `quickstart/azure-demo.yaml`:

```yaml
agent:
  pool: ubuntu          # pool name in Organization settings > Agent pools
  name: ubuntu-01       # optional: run every job on this agent only
```

The quickstart script checks that the pool and agent exist. If a name is wrong, it lists the pools and agents that do exist. It also checks the agent is online, adds the pool to both projects if needed, and authorizes the pipelines to use the pool, so you do not have to click *Permit*.

## What the agent machine needs

| Component | Why | How to install on Ubuntu |
|---|---|---|
| Docker, and the user running the agent must be in the `docker` group | Every scanner runs in a container | `apt install docker.io && usermod -aG docker <agent-user>`, then restart the agent |
| git 2.30 or later | Fetch the code and work out which commits to scan | `apt install git` |
| Python 3.9 or later, with the venv module | `scripts/setup-python.sh` creates a separate Python environment for each job. The project does not use the `UsePythonVersion@0` task, because on your own machine that task needs Python installed by hand into a special folder | `apt install python3 python3-venv` |
| shellcheck (only for selftest) | Without it, the ShellCheck step in selftest fails instead of being skipped | `apt install shellcheck` |
| bash, coreutils (`sha256sum`), tar | Used by the scripts | Already there |
| Outbound network access to `ghcr.io`, Docker Hub, `semgrep.dev`, PyPI and Trivy's data sources (`ghcr.io/aquasecurity`, `mirror.gcr.io`) | Download scanner images, rules, vulnerability data and PyYAML | Open them on the proxy or firewall |

After installing software or adding the user to the `docker` group, restart the agent service: run `sudo ./svc.sh stop && sudo ./svc.sh start` in the agent folder. The agent only notices new software and new groups when it starts. Check with `sudo -u <agent-user> docker info`, and look at Organization settings → Agent pools → `<pool>` → Agents → `<agent>` → Capabilities.

The agent must be online. The pool must be added to every project that has pipelines (Project settings → Agent pools → Add pool), including the app's project if the app lives in a different project.

## Differences from Microsoft's machines

- The working folder is kept between runs. The security jobs set `workspace: clean: all` so they always start from an empty folder and never reuse old reports or images.
- One agent runs one job at a time. With a single agent, the security stages, build stages, PR gate and full scans wait for each other. A PR may wait longer.
- The disk fills up. Scanner images and the images `save-image` creates stay on the machine. Clean up regularly, for example with a cron job running `docker system prune -af --filter "until=72h"`.
- Trivy's vulnerability data lives in the job's temporary folder, so every job downloads it again. To keep it between runs, set `TRIVY_CACHE_DIR` in the registry to a folder that only the agent's user can write to.

## Security recommendations for real use

On your own agent, the app's build jobs and the security jobs run on the same machine. The app's code is controlled by the app team, so it could leave a process running in the background, change the agent user's files, or create a fake image with the same name as a scanner image. Scanner images are pulled again before every run, but that is not enough to treat the machine as clean.

- Use a separate pool for the security jobs, for example a pool called `security`. App pipelines build on another pool.
- Ideally use single-use agents: every job runs on a fresh machine that is deleted afterwards. Examples are Azure Virtual Machine Scale Set agents, or container agents created for each job.
- Pin scanner images by digest (`TOOL_IMAGE=...@sha256:...`) instead of by tag. A digest identifies exactly one build of the image and cannot be swapped.

For a test environment with a single `ubuntu-01` agent, sharing one pool is fine.
