import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from patchtrace.__main__ import main
from patchtrace.core import command

ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def invoke(self, *arguments):
        output = io.StringIO()
        with patch("sys.argv", ["patchtrace", *arguments]), redirect_stdout(output):
            return main(), output.getvalue()

    def test_assess_and_invalid_version(self):
        status, output = self.invoke("assess", "CVE-2024-2466", "8.6.0")
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output)["assessment"], "unknown")
        self.assertEqual(self.invoke("assess", "CVE-2024-2466", "invalid")[0], 1)

    def test_demo_report_and_benchmark_validation(self):
        with tempfile.TemporaryDirectory() as folder:
            options = ("--db", str(Path(folder) / "evidence.sqlite"))
            self.assertEqual(self.invoke(*options, "report")[0], 1)
            self.assertEqual(self.invoke(*options, "benchmark", "--runs", "0")[0], 1)
            self.assertEqual(self.invoke(*options, "demo", "--simulate-deployment")[0], 0)
            status, output = self.invoke(*options, "report", "--format", "json")
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(output)["summary"]["verified_simulated_rollbacks"], 1)
            self.assertIn("Public CVE remediation: unknown", self.invoke(*options, "report")[1])

    @unittest.skipUnless(shutil.which("docker"), "Docker CLI unavailable")
    def test_compose_isolation(self):
        result = command(["docker", "compose", "config", "--format", "json"], cwd=ROOT)
        self.assertEqual(result["exit_code"], 0, result)
        service = json.loads(result["stdout"])["services"]["lab"]
        self.assertEqual(service["network_mode"], "none")
        self.assertEqual(service["cap_drop"], ["ALL"])
        self.assertEqual(service["user"], "65532:65532")
        self.assertIn("no-new-privileges:true", service["security_opt"])
        self.assertTrue(service["read_only"])
        self.assertNotIn("ports", service)
        self.assertNotIn("volumes", service)
        self.assertGreater(service["pids_limit"], 0)
