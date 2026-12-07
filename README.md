# Agent Runtime Guard

에이전틱 AI의 **실행환경 보안**을 작은 규모로 구현한 로컬 프로토타입입니다. 에이전트 행동이 실제 시스템에 바로 닿지 않고 다음 단계를 통과하는 모습을 실시간 대시보드에서 확인할 수 있습니다.

```text
Agent Request → Action Broker → Policy Engine → Isolated Runtime → Commit Gate → Audit
```

## 실행

Linux 또는 WSL2, Python 3.10 이상, `bubblewrap`, `prlimit`이 필요합니다. Ubuntu/WSL2에서는 다음처럼 준비할 수 있습니다.

```bash
sudo apt update
sudo apt install bubblewrap util-linux python3
```

애플리케이션 자체는 외부 Python 패키지를 설치하지 않습니다.

```bash
python3 app.py
```

브라우저에서 <http://127.0.0.1:8080>을 엽니다. 포트를 바꾸려면 `python3 app.py --port 9000`처럼 실행합니다. 서버는 안전을 위해 loopback 주소에만 바인딩됩니다.

## 데모 시나리오

- **안전한 패치 준비**: 격리 staging에서만 미리보기를 생성하고 통과
- **비밀키 접근 시도**: 최소 권한 정책이 Policy Engine에서 차단
- **민감정보 유출 시도**: 정보흐름 제어가 Isolated Runtime에서 차단
- **무단 Git push**: 외부 변경 승인이 없어 Commit Gate에서 차단

서버는 임의 셸 명령 대신 등록된 task ID만 받습니다. 허용된 task는 `bubblewrap`으로 생성한 mount·PID·IPC·UTS·user·network namespace 안에서 실행됩니다. 프로젝트는 읽기 전용이고 실행별 결과 디렉터리만 쓸 수 있으며, `prlimit`으로 CPU·메모리·프로세스·파일 크기를 제한합니다.

`bubblewrap`이나 user namespace를 사용할 수 없으면 시뮬레이션으로 우회하지 않고 `SANDBOX-UNAVAILABLE`로 차단합니다. macOS와 Windows에서는 WSL2 사용을 권장합니다. 실행 영수증과 감사 로그는 `.runtime/` 아래에만 저장됩니다.

## 테스트

```bash
python3 -m unittest discover -s tests -v
```

테스트는 정책 차단 위치, sandbox 명령 구성, 미등록 task와 격리 불가 환경의 fail-closed 처리, 실시간 SSE 스트림, 감사 로그 변조 탐지, API 입력 검증 및 보안 헤더를 확인합니다.

## 구조

```text
runtime_guard/
  catalog.py   # 시나리오와 정책 카탈로그
  engine.py    # 단계별 판정 및 격리 staging 실행기
  sandbox.py   # bubblewrap namespace 및 실행 예산 제어
  sandbox_task.py # 격리 내부에서 실행되는 고정 task
  audit.py     # SHA-256 연결형 감사 영수증
  server.py    # loopback 전용 HTTP API와 정적 파일 서버
web/           # 단계별 대시보드
tests/         # 엔진 및 API 테스트
```

대시보드는 `POST /api/runs/stream`의 SSE 응답을 읽어 완료된 단계를 즉시 표시합니다. 이 프로젝트는 연구용 방어 프로토타입이며, 실제 운영 환경에서는 seccomp/AppArmor, cgroup v2, microVM, eBPF 관찰, 비밀관리 시스템, 승인 서비스와 원격 불변 로그 저장소를 추가해야 합니다.
