# Threat model

The lab assumes a trusted local operator, Python interpreter, Docker daemon, and checkout. The Compose service runs without a network or published ports, as a non-root UID with capabilities dropped, no privilege escalation, a read-only root, bounded tmpfs, CPU, memory and process limits. Runtime test commands have deadlines and the launcher tears down the Compose project on exit. Docker access and filesystem write access belong to the operator's OS account.

Advisory text and imported SBOM data are untrusted. The parser validates case fields and sends no record fields to a shell. Subprocesses use fixed executables and argument lists. Container identifiers and expected image IDs are validated. Operators should use trusted local checkouts for Git operations and preserve expected hashes independently of artifacts.

The remediator capability in the simulator is an application gate. The operator opts into it using the CLI flag. Users who can edit code or the SQLite file can bypass that gate. The evidence database inherits the workspace's filesystem permissions and carries no cryptographic authenticity guarantee.
