# Architecture

The CLI loads the checked-in case catalog and performs numeric upstream release matching with an optional active TLS backend. Case records are data. References are displayed without fetching or executing them. An advisory match is a version and prerequisite assessment. Public CVE remediation remains unknown pending artifact-level evidence.

Each experiment has a UUID and UTC timestamp. The evidence store commits a running row before executing and updates it with results or an error. JSON includes exit status, diagnostic output, individual command duration, certificate trust-store SHA-256, and simulated artifact identities. A hard interruption leaves a running row visible in exports. Rerunning starts a fresh investigation. The CLI reports missing prerequisites and failed experiments via nonzero exit codes and structured error events. SQLite waits up to five seconds for contested locks.

The simulator compares a checked-in candidate hash to the actual file, gates the deployment on certificate controls, and updates a local slot inside an immediate SQLite transaction. An injected failed health check restores the previous slot through a savepoint. The rollback proof compares stored artifact identities. If the process exits before committing, SQLite rolls back the transaction. These identities refer to fixture files. Docker verification independently checks the running flag and exact local image ID via Docker inspect.

Syft inventories packages in the laboratory image, including base-image packages. Grype findings and inventory version changes are supporting evidence. The comparison groups packages by ecosystem type and name, preserving all reported versions for each group. Patch applicability and artifact identity are independent of vulnerability assessment.

The benchmark uses hand-labeled advisory cases. It measures disagreement between a version-only baseline and a backend-aware assessment, local certificate checks, simulated deployments, rollbacks, and elapsed experiment time. It measures these finite fixtures and does not estimate population-wide accuracy or production recovery time.
