.PHONY: generate check validate test lint all
# Thin wrapper for macOS/Linux. On Windows (no make) use: py tasks.py <task>
generate check validate test lint all:
	python3 tasks.py $@
