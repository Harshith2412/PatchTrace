# PatchTrace

PatchTrace correlates historical curl advisories with upstream source changes, checks local artifact provenance, and records offline certificate and simulated deployment results in SQLite. The repository includes measured results from a Python 3.12 run on ARM64 macOS and a Linux container definition.

## Run locally

Python 3.12, Git, and the OpenSSL 3 or 4 CLI are required. The application and standard-library test suite have no Python package dependencies. `make setup` installs pytest, Coverage.py, and Ruff for CI-style checks.

```sh
make setup
make test
make demo
make benchmark
make report
python3.12 -m patchtrace assess CVE-2024-2466 8.6.0 --backend mbedtls
```

The report uses all rows in its database. To measure an independent experiment, choose a fresh database path with `DB=out/new-run.sqlite` for both `make benchmark` and `make report`. `make clean` removes generated local results and caches. Measured evidence committed with the project lives in [experiments](experiments/).

## Docker laboratory

```sh
make lab
make sbom
python3.12 -m patchtrace compare-sbom before.syft.json after.syft.json
python3.12 -m patchtrace check-patch /path/to/local/repo /path/to/reviewed.patch sha256:<trusted-hash>
```

Use a reviewed patch file and a digest obtained through a trusted channel. Patch checking records the local HEAD and the result of `git apply --check`. Run it against a clean checkout when attributing applicability to a revision.

The Linux lab uses a multi-platform Python base-image index pinned by SHA-256. The apt-installed OpenSSL package follows the Debian repository at build time, so builds may differ. The workflow captures the actual image ID and the SBOM for the resulting image. Runtime networking is disabled. Build-time pulls and scanner database updates require outbound access. ARM64 can run the host suite directly and use a native Linux ARM64 Docker engine or Docker Desktop VM. Linux image execution on ARM64 and AMD64 remains unverified in the measured workspace.

## Evidence

- [Historical advisory and patch analysis](docs/patch-analysis.md)
- [Architecture and evidence semantics](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Measured experiment and limitations](experiments/README.md)
- [Resume evidence](RESUME_EVIDENCE.md)
