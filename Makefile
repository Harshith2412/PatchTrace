PYTHON ?= python3.12
DB ?= out/evidence.sqlite
PATCHTRACE = $(PYTHON) -m patchtrace --db $(DB)

.PHONY: setup test demo benchmark report lab sbom clean
setup:
	$(PYTHON) -m venv .venv
	.venv/bin/python -m pip install pytest coverage ruff

test:
	$(PYTHON) -m unittest discover -s tests -v

demo:
	$(PATCHTRACE) demo --simulate-deployment

benchmark:
	$(PATCHTRACE) benchmark --runs 3 --simulate-deployment

report:
	mkdir -p out
	$(PATCHTRACE) report > out/report.md
	$(PATCHTRACE) report --format json > out/evidence.json

lab:
	PYTHON=$(PYTHON) sh lab/run.sh

sbom:
	syft "docker:$$(cat out/image-id.txt)" -o syft-json=out/lab.sbom.json
	grype sbom:out/lab.sbom.json -o json > out/lab.grype.json

clean:
	rm -rf out .pytest_cache .ruff_cache .coverage
