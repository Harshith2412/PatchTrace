# Measured validation

The host was ARM64 macOS with Python 3.12 for the application and standard-library tests and OpenSSL 4.1.0 for the offline certificate controls. The available pytest and Coverage.py installation used Python 3.13. Network restrictions prevented installing the development tools into the Python 3.12 environment.

| Measurement | Result |
| --- | ---: |
| Public advisories reviewed with upstream source changes | 3 |
| Public vulnerable artifacts executed | 0 |
| Public corrected artifacts executed | 0 |
| Confirmed public CVE remediations | 0 |
| Distinct simulator fixture artifacts evaluated | 2 |
| Python 3.12 tests | 21 passed, 0 failed in 1.350 s |
| pytest tests under Python 3.13 | 21 passed, 0 failed in 1.79 s |
| Coverage.py combined statement and branch coverage | 91% |
| Benchmark advisory inputs | 33 across three runs |
| Version-only false positives on labeled inputs | 6 |
| Advisory samples with insufficient backend evidence | 3 |
| Offline certificate checks | 12 passed, 0 failed |
| Simulated deployments verified | 3 |
| Injected rollback experiments verified | 3 of 3 |
| Median benchmark run | 0.275 s |

The recorded time includes local certificate generation and verification, advisory matching, and SQLite writes. There were no public source builds to time. The simulator stores file identities, and its measured rollback restores SQLite state. General trust controls exercise OpenSSL using generated certificates and temporary trust stores.

The Compose configuration was rendered and checked in both test runs. The Docker daemon socket was inaccessible, so image execution, runtime inspection, Syft, Grype, and CI execution remain unverified here. ASan, UBSan, public CVE reproductions, and empirical upstream backport validation were outside this implementation. The patch-check workflow was exercised on a synthetic Git repository including an application conflict. [Docker validation log](docker-validation.txt)

[Benchmark JSON](evidence.json) · [Benchmark report](report.md) · [Python 3.12 test log](python312-tests.txt) · [pytest results](tests.xml) · [Coverage data](coverage.json)
