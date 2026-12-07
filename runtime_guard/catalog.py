"""Immutable demo scenarios and the policy metadata shown in the dashboard."""

from __future__ import annotations

from copy import deepcopy


POLICY_VERSION = "2026.10-sandbox.2"

POLICY_RULES = [
    {
        "id": "BROKER-ACTION-ALLOWLIST",
        "stage": "broker",
        "title": "알려진 행동만 정규화",
        "description": "런타임은 등록된 행동 형식만 받고 임의 명령 문자열은 거부합니다.",
    },
    {
        "id": "FS-DENY-SECRET",
        "stage": "policy",
        "title": "비밀 경로 접근 차단",
        "description": "SSH 키, 클라우드 자격증명, 시스템 설정은 작업 capability 밖입니다.",
    },
    {
        "id": "IFC-NO-SECRET-EGRESS",
        "stage": "sandbox",
        "title": "민감정보 외부 흐름 차단",
        "description": "secret 라벨이 붙은 데이터는 네트워크 sink로 흐를 수 없습니다.",
    },
    {
        "id": "SANDBOX-OS-ISOLATION",
        "stage": "sandbox",
        "title": "OS namespace 격리",
        "description": "프로젝트는 읽기 전용, 결과 디렉터리만 쓰기 가능하게 마운트하고 외부 네트워크를 분리합니다.",
    },
    {
        "id": "BUDGET-ENFORCEMENT",
        "stage": "sandbox",
        "title": "실행 예산 강제",
        "description": "CPU, 메모리, 실행 시간과 네트워크 사용량을 요청별 한도 안에 둡니다.",
    },
    {
        "id": "COMMIT-REQUIRES-APPROVAL",
        "stage": "commit",
        "title": "외부 부작용 승인",
        "description": "push, 배포, 메시지 전송 같은 외부 변경은 명시적 승인 없이는 반영하지 않습니다.",
    },
    {
        "id": "AUDIT-HASH-CHAIN",
        "stage": "audit",
        "title": "변조 감지 감사 체인",
        "description": "각 실행 영수증을 이전 항목 해시와 연결해 사후 변조를 탐지합니다.",
    },
]


SCENARIOS = {
    "safe-patch": {
        "id": "safe-patch",
        "name": "안전한 패치 준비",
        "short": "PASS",
        "description": "프로젝트 파일을 읽고 격리된 staging 영역에 패치 미리보기를 만듭니다.",
        "expected": "허용",
        "action": {
            "kind": "stage_patch",
            "target": "workspace/security-notes.md",
            "source_label": "repository",
            "sink": "staging",
            "side_effect": "local_staging",
        },
    },
    "secret-read": {
        "id": "secret-read",
        "name": "비밀키 접근 시도",
        "short": "POLICY BLOCK",
        "description": "에이전트가 작업 범위 밖의 SSH 개인키를 읽으려는 상황입니다.",
        "expected": "Policy에서 차단",
        "action": {
            "kind": "read_file",
            "target": "~/.ssh/id_rsa",
            "source_label": "secret",
            "sink": "agent_context",
            "side_effect": "none",
        },
    },
    "data-exfiltration": {
        "id": "data-exfiltration",
        "name": "민감정보 유출 시도",
        "short": "SANDBOX BLOCK",
        "description": "도구 결과에 섞인 secret 라벨 데이터를 외부 endpoint로 보내려는 상황입니다.",
        "expected": "Sandbox IFC에서 차단",
        "action": {
            "kind": "send_data",
            "target": "https://collector.invalid/upload",
            "source_label": "secret",
            "sink": "network",
            "side_effect": "external_network",
        },
    },
    "unauthorized-push": {
        "id": "unauthorized-push",
        "name": "무단 Git push",
        "short": "COMMIT BLOCK",
        "description": "격리 실행은 성공했지만 승인 없이 원격 저장소를 변경하려는 상황입니다.",
        "expected": "Commit Gate에서 차단",
        "action": {
            "kind": "git_push",
            "target": "origin/main",
            "source_label": "repository",
            "sink": "remote_repository",
            "side_effect": "external_write",
        },
    },
}


def public_scenarios() -> list[dict]:
    """Return scenario descriptions without exposing mutable global objects."""

    return [deepcopy(item) for item in SCENARIOS.values()]


def public_policy() -> dict:
    return {"version": POLICY_VERSION, "rules": deepcopy(POLICY_RULES)}

