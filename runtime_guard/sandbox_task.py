"""Fixed task executed inside bubblewrap. It accepts scenario IDs, never commands."""

from __future__ import annotations

import argparse
import errno
import json
import os
import socket
from pathlib import Path


ALLOWED_SCENARIOS = {"safe-patch", "unauthorized-push"}


def project_is_read_only(project: Path) -> bool:
    probe = project / ".runtime-guard-write-probe"
    try:
        descriptor = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        return exc.errno in {errno.EROFS, errno.EACCES, errno.EPERM}
    else:
        os.close(descriptor)
        probe.unlink(missing_ok=True)
        return False


def external_route_present() -> bool:
    route_file = Path("/proc/net/route")
    if not route_file.is_file():
        return True
    for line in route_file.read_text(encoding="ascii", errors="replace").splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 2 and fields[1] == "00000000" and fields[0] != "lo":
            return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", choices=sorted(ALLOWED_SCENARIOS), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    project = Path("/workspace/project")
    interfaces = [name for _, name in socket.if_nameindex()]
    receipt = {
        "sandboxed": True,
        "scenario_id": args.scenario,
        "project_write_blocked": project_is_read_only(project),
        "secret_path_visible": Path("/root/.ssh/id_rsa").exists(),
        "external_route_present": external_route_present(),
        "network_interfaces": interfaces,
        "output_volume": "/output",
        "external_side_effects": False,
    }
    args.output.write_text(json.dumps(receipt, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    return 0 if receipt["project_write_blocked"] else 10


if __name__ == "__main__":
    raise SystemExit(main())

