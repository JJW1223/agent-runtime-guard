from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from runtime_guard.sandbox import BubblewrapExecutor


class BubblewrapCommandTests(unittest.TestCase):
    def test_real_bubblewrap_when_host_allows_user_namespaces(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = Path(__file__).resolve().parent.parent
            executor = BubblewrapExecutor(project, root / "runs")
            if not executor.status()["available"]:
                self.skipTest(executor.status()["reason"])
            result = executor.execute("run-integration", "safe-patch")
        self.assertTrue(result.success, result.summary)
        self.assertTrue(result.evidence["project_write_blocked"])
        self.assertFalse(result.evidence["external_route_present"])

    def test_command_has_required_isolation_and_no_shell(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / "project"
            run_dir = root / "runs" / "run-test"
            project.mkdir()
            run_dir.mkdir(parents=True)
            executor = object.__new__(BubblewrapExecutor)
            executor.project_root = project
            executor.runs_dir = root / "runs"
            executor.bwrap = "/usr/bin/bwrap"
            executor.prlimit = "/usr/bin/prlimit"
            executor.python = "/usr/bin/python3"
            command = executor._command("safe-patch", run_dir)

        joined = " ".join(command)
        self.assertIn("--unshare-all", command)
        self.assertIn("--clearenv", command)
        self.assertIn("--ro-bind", command)
        self.assertIn("--bind", command)
        self.assertIn("--cpu=2", command)
        self.assertNotIn("--share-net", command)
        self.assertNotIn("/bin/sh", joined)
        self.assertNotIn("-c", command)

    def test_unregistered_task_is_denied_before_launch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executor = object.__new__(BubblewrapExecutor)
            executor.runs_dir = root
            executor._status = {"available": True, "backend": "bubblewrap", "reason": "ok"}
            result = executor.execute("run-test", "arbitrary-command")
        self.assertFalse(result.success)
        self.assertEqual("SANDBOX-TASK-DENIED", result.rule_id)


if __name__ == "__main__":
    unittest.main()

