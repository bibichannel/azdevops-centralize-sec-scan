.PHONY: generate check test lint validate all

generate:   ## apps/registry.yaml -> apps/<app>/security-{pr,ci,full}.yml
	python3 scripts/generate_pipelines.py

check:      ## validate registry, tools, policies, exceptions; fail if generated files are stale
	python3 scripts/generate_pipelines.py --check

validate:   ## validate tools + global policy + global exceptions only
	python3 scripts/security_gate.py --policy policies/security-gates.yaml --exceptions policies/exceptions.yaml --tools-dir tools --validate-only

test:
	python3 -m unittest discover -s tests -v

lint:
	shellcheck -x scripts/*.sh tools/*/run.sh

all: check test lint
