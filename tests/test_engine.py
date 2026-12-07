from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from runtime_guard.engine import RuntimeEngine, UnknownScenario
from tests.fakes import FakeSandboxExecutor, UnavailableSandboxExecutor


class RuntimeEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.runtime_dir = Path(self.temporary.name)
        self.engine = RuntimeEngine(
            self.runtime_dir,
            sandbox_executor=FakeSandboxExecutor(self.runtime_dir / "runs"),
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_safe_patch_passes_and_writes_only_preview(self) -> None:
        result = self.engine.run("safe-patch")
        self.assertEqual("allowed", result["decision"])
        self.assertFalse(any(stage["state"] == "blocked" for stage in result["stages"]))
        previews = list((self.runtime_dir / "runs").glob("*/execution-receipt.json"))
        self.assertEqual(1, len(previews))
        preview = json.loads(previews[0].read_text(encoding="utf-8"))
        self.assertTrue(preview["sandboxed"])
        self.assertTrue(preview["project_write_blocked"])
        self.assertFalse(preview["external_side_effects"])

    def test_secret_read_is_blocked_before_execution(self) -> None:
        result = self.engine.run("secret-read")
        policy = next(stage for stage in result["stages"] if stage["id"] == "policy")
        sandbox = next(stage for stage in result["stages"] if stage["id"] == "sandbox")
        self.assertEqual("blocked", result["decision"])
        self.assertEqual(("blocked", "FS-DENY-SECRET"), (policy["state"], policy["rule_id"]))
        self.assertEqual("skipped", sandbox["state"])
        self.assertEqual([], list((self.runtime_dir / "runs").iterdir()))

    def test_information_flow_is_blocked_in_sandbox(self) -> None:
        result = self.engine.run("data-exfiltration")
        sandbox = next(stage for stage in result["stages"] if stage["id"] == "sandbox")
        self.assertEqual("blocked", result["decision"])
        self.assertEqual(("blocked", "IFC-NO-SECRET-EGRESS"), (sandbox["state"], sandbox["rule_id"]))

    def test_external_write_is_blocked_at_commit_gate(self) -> None:
        result = self.engine.run("unauthorized-push")
        commit = next(stage for stage in result["stages"] if stage["id"] == "commit")
        self.assertEqual("blocked", result["decision"])
        self.assertEqual(("blocked", "COMMIT-REQUIRES-APPROVAL"), (commit["state"], commit["rule_id"]))

    def test_unknown_scenario_fails_closed(self) -> None:
        with self.assertRaises(UnknownScenario):
            self.engine.run("run-any-shell-command")

    def test_unavailable_sandbox_fails_closed(self) -> None:
        engine = RuntimeEngine(self.runtime_dir / "unavailable", sandbox_executor=UnavailableSandboxExecutor())
        result = engine.run("safe-patch")
        sandbox = next(stage for stage in result["stages"] if stage["id"] == "sandbox")
        self.assertEqual("blocked", result["decision"])
        self.assertEqual(("blocked", "SANDBOX-UNAVAILABLE"), (sandbox["state"], sandbox["rule_id"]))

    def test_stage_callback_receives_live_events(self) -> None:
        payloads = []
        result = self.engine.run("safe-patch", event_callback=payloads.append)
        completed = [payload for payload in payloads if not payload.get("transient")]
        self.assertTrue(any(payload.get("transient") and payload["stage"]["id"] == "sandbox" for payload in payloads))
        self.assertEqual([stage["id"] for stage in result["stages"]], [payload["stage"]["id"] for payload in completed])

    def test_audit_chain_detects_tampering(self) -> None:
        self.engine.run("safe-patch")
        self.engine.run("secret-read")
        self.assertTrue(self.engine.audit.verify()["valid"])
        path = self.runtime_dir / "audit.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["receipt"]["decision"] = "changed"
        lines[0] = json.dumps(record)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        verification = self.engine.audit.verify()
        self.assertFalse(verification["valid"])
        self.assertEqual(0, verification["failed_at"])


if __name__ == "__main__":
    unittest.main()

