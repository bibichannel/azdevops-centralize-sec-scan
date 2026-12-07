# Glossary

This page explains the words that come up across the docs. If you are new to Azure DevOps or to this project, skim it first.

## Azure DevOps

- Pipeline: a series of automatic steps that runs when something changes in a repository, for example build the code, run the tests, deploy. A pipeline is described in a YAML file, usually called `azure-pipelines.yml`.
- Stage, job, step: three levels that split up a pipeline. A pipeline has several stages (for example "build" and "deploy"). Each stage has one or more jobs. Each job runs on one machine and has several steps, and each step is one command or one task.
- Agent: the machine that actually runs a job. A Microsoft-hosted agent is a virtual machine that Microsoft provides, a new one for every job. A self-hosted agent is a machine you set up and look after yourself.
- Parallel job: how many jobs can run at the same time in the organization. With only one parallel job, jobs wait in line for each other.
- Template and `extends`: a template is a reusable YAML file. When an app's pipeline file says `extends: template: ...`, the pipeline is built from that template. The template can add steps before and after the app's own part.
- Pull request (PR): a request to merge code from one branch into another, usually into `main`. Other people review and approve it before it is merged.
- Branch policy: a rule set on a branch, for example "every change to `main` must go through a PR" or "a PR needs a reviewer".
- Build Validation: a kind of branch policy. Every time a PR is opened or updated, Azure DevOps runs a pipeline. If the pipeline fails, the PR cannot be merged.
- Required reviewer: a branch policy that makes a person or a group approve the PR. It can be limited to one file, for example only when the PR changes `azure-pipelines.yml`.
- Environment, service connection: an environment stands for a place you deploy to, for example `dev-01-prod`. A service connection stores the credentials a pipeline uses to reach an outside system, for example Azure or a container registry.
- Required template check: a rule attached to an environment or a service connection. A pipeline may only use that resource if it `extends` one specific template.
- PAT (Personal Access Token): a secret string used instead of a password when a script calls the Azure DevOps API. A PAT has limited permissions and an expiry date.
- Build service: the account Azure DevOps uses to run pipelines. Its permissions decide which repositories a pipeline can read.

## This project

- cicd-security: the Security team's repository. It holds the templates, the scripts, the scanner configuration, and the rules that decide when to block.
- Security team, app team: the Security team looks after the cicd-security repository. An app team writes and runs one application and does its own build and deployment.
- Envelope: the main template of the project (`templates/envelope.yml`). Every app pipeline must `extends` the envelope. The envelope adds the security stages before build and before deployment.
- Security stages: the two stages the envelope adds. `security_source` scans the code before the build. `security_image` scans the container image after the build and before deployment.
- Scanner: a program that looks for security problems. The project uses Gitleaks (finds passwords and tokens committed to the code), Semgrep (finds bugs in the code), Trivy (finds libraries with known vulnerabilities) and Trivy image (finds vulnerabilities in a container image).
- Finding: one problem a scanner found, for example a token in `config.py` on line 12.
- Severity: how serious a finding is: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`.
- Gate: the step that reads the results of every scanner and decides pass or fail. If the gate fails, the stages after it do not run.
- Fail closed: when the gate is not sure, it fails. For example, if a scanner crashes halfway, the gate fails instead of assuming there were no problems.
- Registry: the file `apps/registry.yaml`. It lists the apps under management, which scanners each app uses, and whether an app must build an image.
- Policy: the files in `policies/`. They say which severities block and which only warn.
- Exception: permission to ignore one specific finding, for example a false positive. The Security team approves it, and it expires after at most 90 days.
- Kill switch: a way to loosen the gate during an incident, for example when a new scanner version reports false positives everywhere. The Security team approves it, and it expires after at most 30 days.
- Audit and enforce: the two gate modes. In enforce mode, problems fail the pipeline. In audit mode, they only show as warnings. Audit is often used for the first few weeks after an app starts using the gate.
- Tag and pinning: a tag is a fixed name attached to one commit, for example `v2`. When an app pipeline pins the envelope to tag `v2`, it always uses the code at that commit, whatever happens on `main`.
- Compliance audit: a pipeline that runs every day, checks that every app uses the envelope correctly, and reports anything missing or changed.
- SBOM: a list of every component (libraries, packages) in the code or in an image. You look things up in it when a new vulnerability is announced.
- SecureOne: the platform where the Security team keeps the findings of every app in one place. After the gate, each security job sends the report of every scanner to SecureOne ([secureone.md](secureone.md)).
- Asset, asset group: in SecureOne, an asset is one thing being scanned, here one repository on one branch. An asset group puts the assets of one team or product together.
- PR gate (`sec-<app>-pr`): a pipeline the Security team owns. It runs for every PR into the app's main branch through Build Validation.
