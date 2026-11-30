.PHONY: test validate lint

test:
	python3 -m unittest discover -s tests -v

validate:
	python3 scripts/security_gate.py --policy policies/security-gates.yaml --exceptions policies/exceptions.yaml --validate-only

lint:
	shellcheck -x scripts/*.sh
