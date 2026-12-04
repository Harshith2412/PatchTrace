"""Unit and local integration tests runnable with pytest or unittest."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from patchtrace.core import (
    assess, command, compare, digest, load_cases, patch_check, verify_container, version,
)
from patchtrace.lab import Evidence, benchmark, experiment, tls_checks

ROOT = Path(__file__).resolve().parents[1]


class LocalTest(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)

    def write(self, name, contents):
        path = self.root / name
        path.write_text(contents)
        return path


class AdvisoryTests(LocalTest):
    def test_catalog(self):
        self.assertEqual(len(load_cases(ROOT / "cases")), 3)

    def test_version_boundaries(self):
        case = load_cases(ROOT / "cases")["CVE-2024-2004"]
        self.assertEqual(assess(case, "7.84.0"), "outside_range")
        self.assertEqual(assess(case, "7.85.0"), "affected_by_advisory")
        self.assertEqual(assess(case, "8.6.0"), "affected_by_advisory")
        self.assertEqual(assess(case, "8.6.1"), "unknown")
        self.assertEqual(assess(case, "8.7.0"), "outside_range")

    def test_backend_prerequisite(self):
        case = load_cases(ROOT / "cases")["CVE-2024-2466"]
        self.assertEqual(assess(case, "8.6.0", "mbedtls"), "affected_by_advisory")
        self.assertEqual(assess(case, "8.6.0", "openssl"), "prerequisite_absent")
        self.assertEqual(assess(case, "8.6.0"), "unknown")

    def test_distribution_suffix_requires_other_evidence(self):
        with self.assertRaises(ValueError):
            version("8.6.0-ubuntu1")

    def test_invalid_case(self):
        self.write("invalid.json", '{"id":"CVE-2024-2004"}')
        with self.assertRaises(ValueError):
            load_cases(self.root)

    def test_duplicate_case(self):
        record = (ROOT / "cases/CVE-2024-2004.json").read_text()
        self.write("one.json", record)
        self.write("two.json", record)
        with self.assertRaises(ValueError):
            load_cases(self.root)


class ArtifactTests(LocalTest):
    def test_inventory_diff(self):
        def sbom(name, packages):
            return self.write(name, json.dumps({"artifacts": [
                {"type": "deb", "name": package, "version": release}
                for package, release in packages
            ]}))

        old = sbom("old.json", [("a", "1"), ("a", "2"), ("c", "1"), ("d", "1")])
        new = sbom("new.json", [("a", "2"), ("b", "1"), ("d", "1")])
        report = compare(old, new)
        self.assertEqual([row["change"] for row in report["changes"]],
                         ["changed", "added", "removed"])
        self.assertEqual(report["changes"][0]["before"], ["1", "2"])
        self.assertEqual(report["after_sbom_digest"], digest(new))

    def test_patch_conflict_and_integrity(self):
        self.write("sample.txt", "original\n")
        for args in (
            ["init"],
            ["add", "sample.txt"],
            ["-c", "user.name=Lab", "-c", "user.email=lab@example.invalid",
             "commit", "-m", "baseline"],
        ):
            result = command(["git", *args], cwd=self.root)
            self.assertEqual(result["exit_code"], 0, result)
        self.write("sample.txt", "corrected\n")
        diff = command(["git", "diff"], cwd=self.root)
        patch_file = self.write("sample.patch", diff["stdout"])
        self.assertEqual(command(["git", "restore", "sample.txt"], cwd=self.root)["exit_code"], 0)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            patch_check(self.root, patch_file, "sha256:" + "0" * 64)
        passed = patch_check(self.root, patch_file, digest(patch_file))
        self.assertEqual(passed["applicability"]["exit_code"], 0)
        self.assertEqual((self.root / "sample.txt").read_text(), "original\n")
        self.write("sample.txt", "incompatible\n")
        failed = patch_check(self.root, patch_file, digest(patch_file))
        self.assertNotEqual(failed["applicability"]["exit_code"], 0)

    @patch("patchtrace.core.command")
    def test_runtime_identity(self, run):
        artifact = "sha256:" + "a" * 64
        for image, running, expected in [(artifact, "true", True), (artifact, "false", False),
                                         ("sha256:" + "b" * 64, "true", False)]:
            run.return_value = {"exit_code": 0, "stdout": f"{image} {running}\n"}
            self.assertEqual(verify_container("sandbox", artifact)["verified"], expected)
        with self.assertRaises(ValueError):
            verify_container("--help", artifact)

    def test_timeout_is_recorded(self):
        import sys

        result = command([sys.executable, "-c", "import time; time.sleep(2)"], timeout=0.05)
        self.assertIsNone(result["exit_code"])
        self.assertIn("timed out", result["stderr"])


class DeploymentTests(LocalTest):
    def setUp(self):
        super().setUp()
        self.database = self.root / "evidence.sqlite"
        self.store = Evidence(self.database)
        self.baseline = self.write("baseline", "baseline")
        self.candidate = self.write("candidate", "candidate")

    def deploy(self, role="remediator", fail=False, passing=True, expected=None):
        return self.store.deploy(role, "lab", self.baseline, self.candidate,
                                 expected or digest(self.candidate), [{"passed": passing}], fail)

    def test_authorization(self):
        with self.assertRaises(PermissionError):
            self.deploy(role="investigator")

    def test_regression_blocks_deployment(self):
        self.assertEqual(self.deploy(passing=False)["status"], "blocked")

    def test_digest_mismatch_blocks_deployment(self):
        self.assertEqual(self.deploy(expected=digest(self.baseline))["status"], "blocked")

    def test_rollback_restores_baseline(self):
        result = self.deploy(fail=True)
        self.assertEqual(result["status"], "rolled_back")
        self.assertTrue(result["rollback_verified"])
        self.assertEqual(result["active_id"], digest(self.baseline))

    def test_rollback_restores_most_recent_verified_state(self):
        self.assertEqual(self.deploy()["status"], "verified")
        previous = digest(self.candidate)
        self.candidate = self.write("new-candidate", "new release")
        self.store = Evidence(self.database)
        self.assertEqual(self.deploy(fail=True)["active_id"], previous)

    def test_evidence_persists_on_reopen(self):
        self.store.record("completed", "passed", {"value": 1})
        self.store.record("interrupted", "running")
        self.assertEqual([item["status"] for item in Evidence(self.database).export()],
                         ["passed", "running"])

    def test_openssl_checks_with_diagnostic_controls(self):
        results = tls_checks()
        self.assertEqual(len(results), 4)
        self.assertTrue(all(check["passed"] for check in results), results)
        self.assertEqual(sum(check["exit_code"] == 0 for check in results), 1)

    def test_full_simulated_experiment(self):
        self.assertTrue(experiment(self.store, load_cases(ROOT / "cases"), ROOT, remediate=True))
        runs = self.store.export()
        summary = benchmark(runs)
        self.assertEqual(summary["verified_simulated_rollbacks"], 1)
        self.assertEqual(summary["version_only_false_positives"], 2)
        self.assertEqual(summary["insufficient_evidence"], 1)
        self.assertEqual(runs[0]["evidence"]["public_cve_remediation"], "unknown")


if __name__ == "__main__":
    unittest.main()
