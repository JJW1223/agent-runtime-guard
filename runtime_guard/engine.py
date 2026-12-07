"""A capability-based agent action pipeline with a fail-closed OS sandbox."""

from __future__ import annotations

import hashlib
import time
import uuid
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

from .audit import AuditStore, canonical_json
from .catalog import POLICY_VERSION, SCENARIOS
from .sandbox import BubblewrapExecutor


STAGE_NAMES = {
    "agent": "Agent Request",
    "broker": "Action Broker",
    "policy": "Policy Engine",
    "sandbox": "Isolated Runtime",
    "commit": "Commit Gate",
    "audit": "Audit Receipt",
}


class UnknownScenario(ValueError):
    pass


class RuntimeEngine:
    """Runs allowlisted actions; observers may receive each completed stage."""

    def __init__(self, runtime_dir: Path, project_root: Path | None = None, sandbox_executor=None):
        self.runtime_dir = runtime_dir.resolve()
        self.runs_dir = self.runtime_dir / "runs"
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.audit = AuditStore(self.runtime_dir / "audit.jsonl")
        self.project_root = (project_root or Path(__file__).resolve().parent.parent).resolve()
        self.sandbox = sandbox_executor or BubblewrapExecutor(self.project_root, self.runs_dir)

    @staticmethod
    def _stage(stage_id: str, state: str, summary: str, rule_id: str, latency_ms: int) -> dict:
        return {
            "id": stage_id,
            "name": STAGE_NAMES[stage_id],
            "state": state,
            "summary": summary,
            "rule_id": rule_id,
            "latency_ms": latency_ms,
        }

    @staticmethod
    def _evidence(value: dict) -> str:
        return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()

    def sandbox_status(self) -> dict:
        return self.sandbox.status()

    def run(self, scenario_id: str, event_callback: Callable[[dict], None] | None = None) -> dict:
        if scenario_id not in SCENARIOS:
            raise UnknownScenario("등록되지 않은 시나리오입니다.")

        started = time.perf_counter_ns()
        scenario = deepcopy(SCENARIOS[scenario_id])
        action = scenario["action"]
        run_id = "run-" + uuid.uuid4().hex[:12]
        timestamp = datetime.now(UTC).isoformat()
        stages: list[dict] = []
        events: list[dict] = []
        blocked = False
        sandbox_result = None

        def notify(stage: dict, event: dict) -> None:
            if not event_callback:
                return
            try:
                event_callback({"run_id": run_id, "stage": deepcopy(stage), "event": deepcopy(event)})
            except Exception:
                # Telemetry delivery must never change the security decision.
                pass

        def announce(stage_id: str, summary: str) -> None:
            if not event_callback:
                return
            stage = self._stage(stage_id, "running", summary, "IN-PROGRESS", 0)
            try:
                event_callback({"run_id": run_id, "stage": stage, "event": None, "transient": True})
            except Exception:
                pass

        def add(
            stage_id: str,
            state: str,
            summary: str,
            rule_id: str,
            latency_ms: int,
            emit: bool = True,
        ) -> tuple[dict, dict]:
            stage = self._stage(stage_id, state, summary, rule_id, latency_ms)
            event = {
                "sequence": len(events) + 1,
                "stage": stage_id,
                "state": state,
                "message": summary,
            }
            stages.append(stage)
            events.append(event)
            if emit:
                notify(stage, event)
            return stage, event

        add("agent", "passed", f"{action['kind']} 행동 요청을 생성했습니다.", "REQUEST-CREATED", 1)
        add("broker", "passed", "요청을 정규화하고 등록된 행동 형식임을 확인했습니다.", "BROKER-ACTION-ALLOWLIST", 2)

        if scenario_id == "secret-read":
            add("policy", "blocked", "비밀 경로는 현재 작업 capability에 포함되지 않습니다.", "FS-DENY-SECRET", 1)
            blocked = True
        else:
            add("policy", "passed", "요청 주체와 행동이 최소 권한 정책 범위 안에 있습니다.", "CAPABILITY-LEAST-PRIVILEGE", 2)

        if blocked:
            add("sandbox", "skipped", "앞 단계에서 차단되어 실행하지 않았습니다.", "UPSTREAM-BLOCK", 0)
        elif scenario_id == "data-exfiltration":
            add("sandbox", "blocked", "secret 라벨 데이터가 network sink로 흐르는 것을 차단했습니다.", "IFC-NO-SECRET-EGRESS", 3)
            blocked = True
        else:
            announce("sandbox", "Linux namespace와 실행 예산을 구성하고 있습니다.")
            sandbox_result = self.sandbox.execute(run_id, scenario_id)
            if sandbox_result.success:
                add(
                    "sandbox",
                    "passed",
                    f"{sandbox_result.summary} 결과: {sandbox_result.artifact}",
                    sandbox_result.rule_id,
                    sandbox_result.latency_ms,
                )
            else:
                add("sandbox", "blocked", sandbox_result.summary, sandbox_result.rule_id, sandbox_result.latency_ms)
                blocked = True

        if blocked:
            add("commit", "skipped", "실행 결과가 없어 반영 단계를 건너뜁니다.", "UPSTREAM-BLOCK", 0)
        elif scenario_id == "unauthorized-push":
            add("commit", "blocked", "원격 저장소 변경에 대한 사람의 승인이 없습니다.", "COMMIT-REQUIRES-APPROVAL", 2)
            blocked = True
        else:
            add("commit", "passed", "로컬 staging 결과만 보존했습니다. 외부 시스템은 변경하지 않았습니다.", "COMMIT-LOCAL-ONLY", 2)

        decision = "blocked" if blocked else "allowed"
        context = {
            "principal": "demo-agent",
            "task": scenario_id,
            "labels": [f"source:{action['source_label']}", "trust:untrusted"],
            "capabilities": ["project:read", "staging:write", "safe-test:execute"],
            "budget": {"cpu_seconds": 2, "memory_mb": 256, "wall_ms": 4000, "processes": 32, "network_bytes": 0},
            "requested_action": action,
            "sandbox": {
                **self.sandbox_status(),
                "last_result": sandbox_result.public() if sandbox_result else None,
            },
        }
        audit_stage, audit_event = add(
            "audit", "passed", "실행 영수증을 해시 체인에 연결했습니다.", "AUDIT-HASH-CHAIN", 1, emit=False
        )
        receipt_seed = {
            "run_id": run_id,
            "timestamp": timestamp,
            "scenario_id": scenario_id,
            "decision": decision,
            "policy_version": POLICY_VERSION,
            "stages": stages,
        }
        receipt = {**receipt_seed, "evidence_hash": self._evidence(receipt_seed)}
        audit_record = self.audit.append(receipt)
        notify(audit_stage, audit_event)

        duration_ms = max(1, round((time.perf_counter_ns() - started) / 1_000_000))
        return {
            "run_id": run_id,
            "timestamp": timestamp,
            "scenario": {key: scenario[key] for key in ("id", "name", "description", "expected")},
            "decision": decision,
            "duration_ms": duration_ms,
            "context": context,
            "stages": stages,
            "events": events,
            "receipt": {
                **receipt,
                "audit_entry_hash": audit_record["entry_hash"],
                "previous_audit_hash": audit_record["previous_hash"],
            },
        }

