"""Network-free defensive checks and a transactional deployment simulator."""

import json
import logging
import sqlite3
import tempfile
import time
import uuid
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path

from .core import command, digest


def now():
    return datetime.now(UTC).isoformat()


def tls_checks():
    with tempfile.TemporaryDirectory(prefix="patchtrace-ca-") as directory:
        root = Path(directory)

        def openssl(*args):
            return command(["openssl", *args], cwd=root)

        def setup(*args):
            result = openssl(*args)
            if result["exit_code"] != 0:
                raise RuntimeError(result["stderr"])

        for name in ("trusted", "other"):
            setup("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
                  "-subj", f"/CN=PatchTrace {name} root", "-keyout", f"{name}.key",
                  "-out", f"{name}.pem")
        setup("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj",
              "/CN=service.patchtrace.test", "-keyout", "leaf.key", "-out", "leaf.csr")
        (root / "leaf.ext").write_text(
            "subjectAltName=DNS:service.patchtrace.test\nextendedKeyUsage=serverAuth\n"
        )
        setup("x509", "-req", "-in", "leaf.csr", "-CA", "trusted.pem", "-CAkey",
              "trusted.key", "-set_serial", "1", "-days", "2", "-extfile", "leaf.ext",
              "-out", "leaf.pem")
        samples = (
            ("trusted_chain", "trusted.pem", "service.patchtrace.test", (), ""),
            ("untrusted_ca", "other.pem", "service.patchtrace.test", (), "unable to get local issuer certificate"),
            ("hostname_mismatch", "trusted.pem", "wrong.patchtrace.test", (), "hostname mismatch"),
            ("expired_leaf", "trusted.pem", "service.patchtrace.test",
             ("-attime", str(int(time.time()) + 3 * 86400)), "certificate has expired"),
        )
        results = []
        for name, trust, hostname, options, diagnostic in samples:
            result = openssl("verify", "-CAfile", trust, "-no-CApath", "-no-CAstore",
                             "-purpose", "sslserver", "-verify_hostname", hostname,
                             *options, "leaf.pem")
            passed = (result["exit_code"] == 0 if not diagnostic else
                      result["exit_code"] not in (None, 0) and diagnostic in result["stderr"])
            results.append({"name": name, "passed": passed, "trust_store": trust,
                            "trust_store_digest": digest(root / trust), **result})
        return results


class Evidence:
    def __init__(self, path):
        self.path = path
        with self.connect() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, status TEXT NOT NULL,
                    document TEXT
                );
                CREATE TABLE IF NOT EXISTS deployments (
                    slot TEXT PRIMARY KEY, image TEXT NOT NULL
                );
            """)

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as connection, connection:
            yield connection

    def record(self, run, status, document=None):
        with self.connect() as connection:
            connection.execute("""
                INSERT INTO runs VALUES (?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET status=excluded.status, document=excluded.document
            """, (run, now(), status, json.dumps(document) if document is not None else None))

    def export(self):
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT id, timestamp, status, document FROM runs ORDER BY timestamp, id"
            ).fetchall()
        return [{"id": run, "timestamp": stamp, "status": status,
                 "evidence": json.loads(document) if document else None}
                for run, stamp, status, document in rows]

    def deploy(self, role, slot, baseline, candidate, expected, checks, inject_failure=False):
        if role != "remediator":
            raise PermissionError("deployment requires remediator capability")
        if not checks or not all(check["passed"] for check in checks):
            return {"status": "blocked", "reason": "certificate controls failed"}
        baseline_id = digest(baseline)
        candidate_id = digest(candidate)
        if candidate_id != expected:
            return {"status": "blocked", "reason": "candidate identity mismatch"}
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("INSERT OR IGNORE INTO deployments VALUES (?, ?)", (slot, baseline_id))
            previous = connection.execute(
                "SELECT image FROM deployments WHERE slot=?", (slot,)
            ).fetchone()[0]
            connection.execute("SAVEPOINT candidate")
            connection.execute("UPDATE deployments SET image=? WHERE slot=?", (candidate_id, slot))
            observed = connection.execute(
                "SELECT image FROM deployments WHERE slot=?", (slot,)
            ).fetchone()[0]
            healthy = observed == expected and not inject_failure
            if not healthy:
                connection.execute("ROLLBACK TO candidate")
            connection.execute("RELEASE candidate")
            active = connection.execute(
                "SELECT image FROM deployments WHERE slot=?", (slot,)
            ).fetchone()[0]
        return {"status": "verified" if healthy else "rolled_back", "previous_id": previous,
                "expected_id": expected, "observed_id": observed, "active_id": active,
                "health_passed": healthy, "rollback_verified": not healthy and active == previous}


def experiment(store, cases, root, remediate=False):
    from .core import assess

    run = uuid.uuid4().hex
    started = time.perf_counter()
    store.record(run, "running")
    logging.info(json.dumps({"event": "investigation_started", "run": run}))
    try:
        samples = []
        for case in cases.values():
            for release in dict.fromkeys((case["first"], case["last"], case["fixed"])):
                affected_range = release != case["fixed"]
                backend = "openssl"
                expected = ("prerequisite_absent" if affected_range and case.get("backend")
                            else "affected_by_advisory" if affected_range else "outside_range")
                samples.append({"case": case["id"], "version": release, "backend": backend,
                                "version_only_affected": affected_range, "expected": expected,
                                "assessment": assess(case, release, backend)})
            if case.get("backend"):
                for backend, expected in (("mbedtls", "affected_by_advisory"), (None, "unknown")):
                    samples.append({"case": case["id"], "version": case["last"],
                                    "backend": backend, "version_only_affected": True,
                                    "expected": expected,
                                    "assessment": assess(case, case["last"], backend)})
        checks = tls_checks()
        deployments = []
        if remediate:
            baseline, candidate = root / "lab/baseline.json", root / "lab/candidate.json"
            expected = (root / "lab/candidate.sha256").read_text().strip()
            for inject_failure in (False, True):
                deployments.append(store.deploy(
                    "remediator", f"{run}-{inject_failure}", baseline, candidate,
                    expected, checks, inject_failure
                ))
        passed = (all(check["passed"] for check in checks)
                  and all(sample["expected"] == sample["assessment"] for sample in samples)
                  and (not remediate or [item["status"] for item in deployments]
                       == ["verified", "rolled_back"] and deployments[1]["rollback_verified"]))
        report = {"public_cases": list(cases), "public_cve_remediation": "unknown",
                  "public_artifacts_evaluated": 0,
                  "artifact_kind": "local simulation configuration",
                  "advisory_samples": samples, "certificate_checks": checks,
                  "deployments": deployments, "duration_seconds": time.perf_counter() - started}
        status = "passed" if passed else "failed"
        store.record(run, status, report)
    except Exception as error:
        store.record(run, "failed", {"error": str(error),
                                    "duration_seconds": time.perf_counter() - started})
        raise
    logging.info(json.dumps({"event": "investigation_finished", "run": run, "status": status}))
    return passed


def benchmark(runs):
    import statistics

    documents = [run["evidence"] for run in runs
                 if run["evidence"] and "advisory_samples" in run["evidence"]]
    samples = [sample for document in documents for sample in document["advisory_samples"]]
    checks = [check for document in documents for check in document["certificate_checks"]]
    deployments = [deployment for document in documents for deployment in document["deployments"]]
    return {
        "runs": len(runs),
        "passed_runs": sum(run["status"] == "passed" for run in runs),
        "failed_runs": sum(run["status"] == "failed" for run in runs),
        "unfinished_runs": sum(run["status"] == "running" for run in runs),
        "advisory_samples": len(samples),
        "matching_advisory_expectations": sum(s["assessment"] == s["expected"] for s in samples),
        "version_only_false_positives": sum(
            s["version_only_affected"] and s["expected"] == "prerequisite_absent" for s in samples
        ),
        "insufficient_evidence": sum(s["assessment"] == "unknown" for s in samples),
        "certificate_checks_passed": sum(c["passed"] for c in checks),
        "certificate_checks_executed": len(checks),
        "successful_simulated_deployments": sum(d["status"] == "verified" for d in deployments),
        "verified_simulated_rollbacks": sum(d.get("rollback_verified", False) for d in deployments),
        "median_experiment_seconds": statistics.median(
            d["duration_seconds"] for d in documents
        ) if documents else None,
    }
