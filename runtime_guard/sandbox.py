"""Fail-closed bubblewrap executor for allowlisted agent tasks."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path


MAX_ARTIFACT_BYTES = 64 * 1024
WALL_TIMEOUT_SECONDS = 4


@dataclass(frozen=True)
class SandboxResult:
    success: bool
    backend: str
    rule_id: str
    summary: str
    latency_ms: int
    artifact: str | None = None
    evidence: dict | None = None

    def public(self) -> dict:
        return asdict(self)


class BubblewrapExecutor:
    """Execute fixed task IDs in Linux namespaces; never accepts a command string."""

    ALLOWED_TASKS = {"safe-patch", "unauthorized-push"}

    def __init__(self, project_root: Path, runs_dir: Path):
        self.project_root = project_root.resolve()
        self.runs_dir = runs_dir.resolve()
        self.bwrap = shutil.which("bwrap")
        self.prlimit = shutil.which("prlimit")
        self.python = self._system_python()
        self._status = self._probe()

    @staticmethod
    def _system_python() -> str | None:
        for candidate in ("/usr/bin/python3", "/usr/local/bin/python3"):
            if Path(candidate).is_file():
                return candidate
        executable = Path(sys.executable).resolve()
        if executable.is_file() and (str(executable).startswith("/usr/") or str(executable).startswith("/usr/local/")):
            return str(executable)
        return None

    def _base_bwrap(self) -> list[str]:
        if not self.bwrap:
            return []
        command = [
            self.bwrap,
            "--die-with-parent",
            "--new-session",
            "--unshare-all",
            "--clearenv",
            "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
            "--setenv", "HOME", "/tmp/home",
            "--setenv", "LANG", "C.UTF-8",
            "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
            "--hostname", "agent-sandbox",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind-try", "/usr/local", "/usr/local",
            "--ro-bind-try", "/bin", "/bin",
            "--ro-bind-try", "/lib", "/lib",
            "--ro-bind-try", "/lib64", "/lib64",
            "--dir", "/etc",
            "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--dir", "/tmp/home",
        ]
        return command

    def _probe(self) -> dict:
        if not sys.platform.startswith("linux"):
            return {"available": False, "backend": "bubblewrap", "reason": "Linux/WSL2 환경이 필요합니다."}
        if not self.bwrap:
            return {"available": False, "backend": "bubblewrap", "reason": "bwrap 실행 파일을 찾을 수 없습니다."}
        if not self.prlimit:
            return {"available": False, "backend": "bubblewrap", "reason": "prlimit 실행 파일을 찾을 수 없습니다."}
        if not self.python:
            return {"available": False, "backend": "bubblewrap", "reason": "격리 영역에서 사용할 시스템 Python을 찾을 수 없습니다."}
        try:
            completed = subprocess.run(
                [*self._base_bwrap(), "--", "/usr/bin/true"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                timeout=2,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"available": False, "backend": "bubblewrap", "reason": f"격리 기능 점검 실패: {type(exc).__name__}"}
        if completed.returncode != 0:
            reason = (completed.stderr or "user namespace를 사용할 수 없습니다.").strip().splitlines()[0][:180]
            return {"available": False, "backend": "bubblewrap", "reason": reason}
        return {
            "available": True,
            "backend": "bubblewrap",
            "reason": "mount, PID, IPC, UTS, user, network namespace 사용 가능",
        }

    def status(self) -> dict:
        return dict(self._status)

    def _command(self, scenario_id: str, run_dir: Path) -> list[str]:
        command = self._base_bwrap()
        command.extend(
            [
                "--ro-bind", str(self.project_root), "/workspace/project",
                "--bind", str(run_dir), "/output",
                "--chdir", "/workspace/project",
            ]
        )
        for hidden in (".git", ".runtime"):
            if (self.project_root / hidden).is_dir():
                command.extend(["--tmpfs", f"/workspace/project/{hidden}"])
        command.extend(
            [
                "--",
                str(self.python),
                "/workspace/project/runtime_guard/sandbox_task.py",
                "--scenario",
                scenario_id,
                "--output",
                "/output/execution-receipt.json",
            ]
        )
        command = [
            self.prlimit,
            "--cpu=2",
            "--as=268435456",
            "--nproc=32",
            "--fsize=1048576",
            "--nofile=64",
            "--",
            *command,
        ]
        return command

    def execute(self, run_id: str, scenario_id: str) -> SandboxResult:
        started = time.perf_counter_ns()
        if scenario_id not in self.ALLOWED_TASKS:
            return self._failure(started, "SANDBOX-TASK-DENIED", "등록되지 않은 sandbox task입니다.")
        if not self._status["available"]:
            return self._failure(started, "SANDBOX-UNAVAILABLE", self._status["reason"])

        run_dir = (self.runs_dir / run_id).resolve()
        if self.runs_dir not in run_dir.parents:
            return self._failure(started, "SANDBOX-PATH-INVALID", "격리 출력 경로 검증에 실패했습니다.")
        run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        artifact = run_dir / "execution-receipt.json"
        try:
            completed = subprocess.run(
                self._command(scenario_id, run_dir),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=WALL_TIMEOUT_SECONDS,
                check=False,
                start_new_session=True,
            )
        except subprocess.TimeoutExpired:
            return self._failure(started, "SANDBOX-TIMEOUT", "격리 작업이 wall-time 한도를 초과했습니다.")
        except OSError as exc:
            return self._failure(started, "SANDBOX-LAUNCH-ERROR", f"격리 실행 실패: {type(exc).__name__}")

        if completed.returncode != 0:
            message = (completed.stderr or completed.stdout or "sandbox process failed").strip().splitlines()[0][:180]
            return self._failure(started, "SANDBOX-EXECUTION-FAILED", message)
        try:
            if artifact.stat().st_size > MAX_ARTIFACT_BYTES:
                raise ValueError("artifact too large")
            evidence = json.loads(artifact.read_text(encoding="utf-8"))
        except (OSError, ValueError, json.JSONDecodeError):
            return self._failure(started, "SANDBOX-RECEIPT-INVALID", "격리 실행 영수증 검증에 실패했습니다.")

        required = {
            "sandboxed": True,
            "project_write_blocked": True,
            "secret_path_visible": False,
            "external_route_present": False,
        }
        if any(evidence.get(key) != value for key, value in required.items()):
            return self._failure(started, "SANDBOX-INVARIANT-FAILED", "격리 불변조건 중 하나 이상이 충족되지 않았습니다.")
        latency_ms = max(1, round((time.perf_counter_ns() - started) / 1_000_000))
        return SandboxResult(
            success=True,
            backend="bubblewrap",
            rule_id="SANDBOX-OS-ISOLATION",
            summary="실제 namespace에서 읽기 전용 프로젝트·출력 전용 볼륨·네트워크 차단을 검증했습니다.",
            latency_ms=latency_ms,
            artifact=str(artifact.relative_to(self.runs_dir.parent)),
            evidence=evidence,
        )

    @staticmethod
    def _failure(started: int, rule_id: str, summary: str) -> SandboxResult:
        latency_ms = max(1, round((time.perf_counter_ns() - started) / 1_000_000))
        return SandboxResult(False, "bubblewrap", rule_id, summary, latency_ms)

