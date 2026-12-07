from __future__ import annotations

import json
from pathlib import Path

from runtime_guard.sandbox import SandboxResult


class FakeSandboxExecutor:
    def __init__(self, runs_dir: Path):
        self.runs_dir = runs_dir

    def status(self) -> dict:
        return {"available": True, "backend": "test-sandbox", "reason": "isolated"}

    def execute(self, run_id: str, scenario_id: str) -> SandboxResult:
        run_dir = self.runs_dir / run_id
        run_dir.mkdir(parents=True)
        artifact = run_dir / "execution-receipt.json"
        evidence = {
            "sandboxed": True,
            "scenario_id": scenario_id,
            "project_write_blocked": True,
            "secret_path_visible": False,
            "external_route_present": False,
            "external_side_effects": False,
        }
        artifact.write_text(json.dumps(evidence), encoding="utf-8")
        return SandboxResult(
            True,
            "test-sandbox",
            "SANDBOX-OS-ISOLATION",
            "격리 검증 완료",
            4,
            str(artifact.relative_to(self.runs_dir.parent)),
            evidence,
        )


class UnavailableSandboxExecutor:
    def status(self) -> dict:
        return {"available": False, "backend": "bubblewrap", "reason": "user namespace disabled"}

    def execute(self, run_id: str, scenario_id: str) -> SandboxResult:
        return SandboxResult(False, "bubblewrap", "SANDBOX-UNAVAILABLE", "user namespace disabled", 1)

