#!/usr/bin/env python3
"""Check false denies against a running guard and a benign loopback TLS server."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
UNIT = "kernox-ktls-prevention.service"
SCOPE = "/sys/fs/cgroup/kernox-protect-ktls/cgroup.procs"


def invocation():
    if subprocess.run(["systemctl", "is-active", "--quiet", UNIT], timeout=5).returncode:
        raise RuntimeError("Enable blocking in Kernox and wait for Attached")
    value = subprocess.check_output(
        ["systemctl", "show", "--property=InvocationID", "--value", UNIT],
        text=True, timeout=5,
    ).strip()
    if not re.fullmatch(r"[0-9a-f]{32}", value) or not int(value, 16):
        raise RuntimeError("No active prevention service invocation")
    return value


def workload(argv, scoped):
    if scoped:
        command = [
            "sudo", "-n", "/bin/sh", "-c",
            'printf "%s\n" "$$" > "$1" || exit; shift; printf "%s\n" "$$"; '
            'uid=$1 gid=$2; shift 2; exec /usr/bin/setpriv --reuid "$uid" '
            '--regid "$gid" --init-groups --no-new-privs -- "$@"',
            "scope", SCOPE, str(os.getuid()), str(os.getgid()), *argv,
        ]
    else:
        command = ["/bin/sh", "-c", 'printf "%s\n" "$$"; exec "$@"', "workload", *argv]
    output = subprocess.check_output(command, text=True, timeout=10)
    pid, _, report = output.partition("\n")
    print(report.strip())
    return int(pid)


def decisions(run, start):
    output = subprocess.check_output(
        ["sudo", "-n", "/usr/bin/journalctl", "--no-pager", "--output=cat",
         f"_SYSTEMD_INVOCATION_ID={run}"],
        text=True, timeout=5,
    )
    if any(line.startswith("Coverage gap:") for line in output.splitlines()):
        raise RuntimeError("The service reported a coverage gap; audit results are incomplete")
    return [
        event for line in output.splitlines() if line.startswith("{")
        if (event := json.loads(line)).get("event") == "ktls_policy_decision"
        and event["monotonic_ns"] >= start
    ]


def main(cert):
    client = ROOT / "build/ktls-vm-client"
    tcp = ROOT / "build/ktls-vm-tcp"
    if not all(os.access(program, os.X_OK) for program in (client, tcp)):
        raise RuntimeError("Run make build/ktls-vm-client build/ktls-vm-tcp first")
    run = invocation()
    subprocess.run(["sudo", "-v"], check=True)
    start = time.monotonic_ns()
    quiet = {
        workload([client, "ktls", cert], scoped=False),
        workload([client, "userspace", cert], scoped=True),
        workload([tcp], scoped=True),
    }
    blocked = workload([client, "fallback", cert], scoped=True)
    for _ in range(10):
        events = decisions(run, start)
        if any(event["pid"] in quiet for event in events):
            raise RuntimeError("Unexpected policy decision for a benign look-alike")
        hits = [event for event in events if event["pid"] == blocked]
        if hits:
            if any(event["decision"] != "deny" for event in hits) or invocation() != run:
                raise RuntimeError("Unexpected policy decision or service restarted during the test")
            print("PASS: the scoped kTLS request fell back, with a deny and zero look-alike decisions.")
            return
        time.sleep(0.2)
    raise RuntimeError("Missing audit deny for the scoped kTLS request")


if __name__ == "__main__":
    if len(sys.argv) != 2 or os.getuid() == 0 or os.geteuid() == 0:
        sys.exit("Run as the desktop user: python3 tests/check-prevention-benign.py LOOPBACK_CERT")
    try:
        main(Path(sys.argv[1]).resolve(strict=True))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL: {error}")
