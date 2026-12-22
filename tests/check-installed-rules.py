#!/usr/bin/env python3
"""Exercise the installed alert rules using benign activity and a synthetic positive."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
KERNOX = "/usr/local/bin/kernox"
STATUS = "/run/kernox/dashboard"
KTLS_ID = "CVE-2026-145930"


def installed(command):
    return subprocess.check_output([KERNOX, command, STATUS], text=True, timeout=5)


def recent_events(since):
    return [
        event for line in installed("events").splitlines()
        if (event := json.loads(line)).get("monotonic_ns", 0) >= since
    ]


def wait_for_event(since, matches):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        events = recent_events(since)
        if any(matches(event) for event in events):
            return events
        time.sleep(0.1)
    raise RuntimeError("no matching event reached the installed daemon")


def wait_for_server(server):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline and server.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", 4443), timeout=0.2):
                pass
            if server.poll() is None:
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("the temporary loopback TLS server could not start on port 4443")


def loopback_ktls(client):
    with tempfile.TemporaryDirectory(prefix="kernox-loopback-") as directory:
        cert = Path(directory) / "cert.pem"
        key = Path(directory) / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
            "-keyout", key, "-out", cert,
        ], check=True, capture_output=True, timeout=10)
        with subprocess.Popen([
            "openssl", "s_server", "-accept", "127.0.0.1:4443", "-cert", cert, "-key", key,
            "-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256", "-www",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as server:
            try:
                wait_for_server(server)
                with subprocess.Popen([client, "ktls", cert], stdout=subprocess.PIPE, text=True) as request:
                    try:
                        output, _ = request.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        request.kill()
                        request.wait()
                        raise
                    if request.returncode:
                        raise RuntimeError(output.strip() or "the loopback client did not negotiate kernel TLS")
                    return request.pid
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        server.kill()


def check_live_ktls(client):
    since = time.monotonic_ns()
    pid = loopback_ktls(client)
    wait_for_event(since, lambda event:
        event.get("event") == "ktls_configuration_attempt"
        and event.get("classification") == "telemetry"
        and event.get("pid") == pid)
    if any(event.get("classification") == "alert" and event.get("pid") == pid
           for event in recent_events(since)):
        raise RuntimeError("the benign kTLS request produced an unexpected alert")
    print("PASS: loopback kTLS was active and produced telemetry without an alert.")


def check_privilege_fixture():
    subprocess.run([ROOT / "build/filter-test"], check=True, timeout=5)
    output = subprocess.check_output([ROOT / "build/loopback-test", "--privilege"], timeout=5)
    if output != (ROOT / "tests/privilege_event.jsonl").read_bytes():
        raise RuntimeError("the synthetic privilege-correlation alert did not match the expected record")
    print("PASS: a synthetic privilege transition produced the expected alert record.")


def main():
    if os.geteuid() == 0:
        sys.exit("Run as your normal desktop user. This test needs no sudo.")
    try:
        rules = installed("rules")
        lines = [tuple(part.strip() for part in line.split("·")) for line in rules.splitlines()]
        enabled = {(parts[0], *parts[-2:]) for parts in lines if len(parts) in (3, 4)}
        if (KTLS_ID, "Privilege correlation", "Enabled") not in enabled:
            raise RuntimeError(f"{KTLS_ID} must be enabled in Privilege correlation mode before testing")
        subprocess.run(["make", "build/filter-test", "build/loopback-test", "build/ktls-vm-client"], cwd=ROOT, check=True)

        checks = (
            ("Benign kTLS telemetry", lambda: check_live_ktls(ROOT / "build/ktls-vm-client")),
            ("Synthetic kTLS privilege alert", check_privilege_fixture),
        )
        failed = False
        for name, check in checks:
            try:
                check()
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                print(f"FAIL {name}: {error}", file=sys.stderr)
                failed = True
        return int(failed)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Kernox test: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
