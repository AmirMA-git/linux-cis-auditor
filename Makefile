.PHONY: lint test sarif

lint:
	bash -n bin/bastion-audit.sh

test: lint
	python3 -m unittest discover -s tests -v

sarif:
	python3 tools/bastion_diff.py --baseline samples/baseline-host.json --current samples/drifted-host.json --sarif-out reports/bastion.sarif
