# Resume evidence

- Built a Python and SQLite security evidence CLI and analyzed upstream changes for three historical curl CVEs. Matched 33 of 33 labeled advisory assessments and flagged three assessments with insufficient backend evidence. [Patch analysis](docs/patch-analysis.md) · [Benchmark data](experiments/evidence.json)
- Implemented offline OpenSSL certificate validation and passed 12 controls across three runs, covering trusted chains, unknown CAs, hostname mismatches, and expiration. [Raw certificate results](experiments/evidence.json)
- Implemented digest-gated staged deployment and verified restoration of the previous fixture identity in three of three simulated health failures. The median full experiment took 0.275 seconds. [Simulator](patchtrace/lab.py) · [Measured results](experiments/report.md)
- Tested advisory parsing, Git patch integrity, artifact verification, and rollback with 21 passing tests under Python 3.12. Measured 91% combined statement and branch coverage in a separate Python 3.13 pytest run. [Test log](experiments/python312-tests.txt) · [Coverage report](experiments/coverage.json)
