#!/usr/bin/env python3
"""Check the 12 signed Kernox rules in a Linux VM or an explicitly selected host."""

import argparse
from contextlib import ExitStack, contextmanager
import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import platform
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

ALERTS = (
    "CVE-2026-145930", "CVE-2026-53034", "CVE-2026-74335",
    "CVE-2026-98941", "CVE-2026-99141", "CVE-2026-99179",
)
# Each positive names an ordinary operation and the expected policy audit field.
PREVENTION = {
    "afalg-deny": (("afalg", "family", 38),),
    "l2cap-deny": (("l2cap", "operation", 1),),
    "libvirt-ro-deny": (("libvirt-ro", "operation", 5), ("libvirt-legacy", "operation", 5)),
    "pppoe-deny": (("pppoe", "operation", 1),),
    "tcp-filter-deny": (("tcp4-filter", "operation", 7), ("tcp6-filter", "operation", 7)),
    "tun-deny": (("tun", "operation", 1), ("tap", "operation", 1)),
}
LOOK_ALIKES = {
    "libvirt-ro-deny": ("libvirt-rw", "other-ro"),
    "tcp-filter-deny": ("udp-filter",),
}
HOST_MODULES = {
    "afalg-deny": ("af_alg",),
    "l2cap-deny": ("bluetooth",),
    "pppoe-deny": ("pppox", "pppoe"),
    "tun-deny": ("tun",),
}
LIBVIRT = {
    "libvirt-ro": "/run/libvirt/kernox-test-sock-ro",
    "libvirt-legacy": "/var/run/libvirt/kernox-legacy-test-sock-ro",
    "libvirt-rw": "/run/libvirt/kernox-test-sock",
    "other-ro": "/run/kernox-test-sock-ro",
}
ROOTS = Path("/etc/kernox/attestation-roots.jsonl")
TRUST = ROOTS if os.path.lexists(ROOTS) else Path("/etc/kernox/maintainers.gpg")
CGROUPS = Path("/sys/fs/cgroup")


class BaselineUnavailable(RuntimeError):
    """The kernel or a prior policy denied an operation before the test."""


def command(*argv, timeout=15):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout).strip() or f"{argv[0]} failed")
    return result.stdout


def ordinary_network():
    address = ("127.0.0.1", 0)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(address)
        listener.listen(1)
        with socket.create_connection(listener.getsockname(), timeout=2) as client:
            client.sendall(b"K")
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(2)
                if peer.recv(1) != b"K":
                    raise RuntimeError("TCP loopback payload mismatch")
    with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender):
        receiver.bind(address)
        receiver.settimeout(2)
        sender.sendto(b"K", receiver.getsockname())
        if receiver.recv(1) != b"K":
            raise RuntimeError("UDP loopback payload mismatch")


def socket_filter(operation):
    class Filter(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                    ("jf", ctypes.c_ubyte), ("value", ctypes.c_uint32)]

    class Program(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ushort), ("instructions", ctypes.POINTER(Filter))]

    instruction = Filter(0x06, 0, 0, 0xffffffff)  # A classic BPF filter that accepts every packet.
    program = Program(1, ctypes.pointer(instruction))
    family = socket.AF_INET6 if operation == "tcp6-filter" else socket.AF_INET
    kind = socket.SOCK_DGRAM if operation == "udp-filter" else socket.SOCK_STREAM
    with socket.socket(family, kind) as candidate:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.setsockopt(candidate.fileno(), socket.SOL_SOCKET, 26,
                          ctypes.byref(program), ctypes.sizeof(program)):
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))


def exercise(operation):
    if operation == "ordinary":
        ordinary_network()
    elif operation in LIBVIRT:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(LIBVIRT[operation])
    elif operation in ("tcp4-filter", "tcp6-filter", "udp-filter"):
        socket_filter(operation)
    elif operation in ("tun", "tap"):
        # Keep temporary interfaces invisible to the host's network services.
        os.unshare(os.CLONE_NEWNET)
        flags = (1 if operation == "tun" else 2) | 0x1000  # IFF_TUN/TAP | IFF_NO_PI
        # Linux x86-64 struct ifreq and TUNSETIFF. Closing the fd removes the test interface.
        with open("/dev/net/tun", "rb+", buffering=0) as device:
            fcntl.ioctl(device, 0x400454ca, struct.pack("16sH22x", b"", flags))
    else:
        family, kind = {
            "afalg": (socket.AF_ALG, socket.SOCK_SEQPACKET),
            "pppoe": (socket.AF_PPPOX, socket.SOCK_STREAM),
            "l2cap": (socket.AF_BLUETOOTH, socket.SOCK_SEQPACKET),
        }[operation]
        with socket.socket(family, kind, 0):
            pass


def worker(operation, scope):
    if scope:
        (Path(scope) / "cgroup.procs").write_text(str(os.getpid()))
    try:
        exercise(operation)
    except OSError as error:
        print(error.errno or errno.ETIMEDOUT)
    else:
        print(0)


def probe(operation, expected, report, scope=None):
    with subprocess.Popen(
        [sys.executable, "-B", __file__, "--probe", operation, str(scope or "")],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as child:
        try:
            result, message = child.communicate(timeout=6)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            raise RuntimeError(f"{operation}: timed out")
        except KeyboardInterrupt:
            child.kill()
            child.communicate()
            raise
        if child.returncode:
            raise RuntimeError(f"{operation}: {message.strip() or 'probe failed'}")
        actual = int(result.strip())
        with (report / "probes.jsonl").open("a") as log:
            print(json.dumps(dict(operation=operation, pid=child.pid, scope=str(scope or "outside"),
                                  expected_errno=expected, errno=actual)), file=log)
        if actual != expected:
            location = scope.name if scope else "outside"
            raise RuntimeError(f"{operation} in {location}: expected errno {expected}, got "
                               f"{actual} ({os.strerror(actual)})")
        return child.pid


@contextmanager
def running(argv, output, errors):
    with output.open("w") as stdout, errors.open("w") as stderr:
        with subprocess.Popen(argv, stdout=stdout, stderr=stderr) as child:
            try:
                yield child
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()


def wait_ready(child, path, marker):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and child.poll() is None:
        if marker in path.read_text():
            return
        time.sleep(0.1)
    raise RuntimeError(f"{marker.strip()} was not confirmed. See {path.name}")


def select_packages(directory, verify, expected, report):
    packages = {}
    for package in sorted(directory.iterdir()):
        if package.is_symlink() or not package.is_dir():
            raise RuntimeError(f"unexpected entry in {directory.name}: {package.name}")
        try:
            metadata = command(*verify, package, "--identity").strip()
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            print(f"FAIL {directory.name}/{package.name}: signature or package check failed: {error}")
            continue
        identity = metadata.split("\t")[0]
        if identity not in expected or identity in packages:
            raise RuntimeError(f"unexpected or duplicate signed rule {identity}")
        packages[identity] = package
        with (report / "verified.txt").open("a") as entries:
            print(metadata, file=entries)
    return packages


def check_alerts(kernox, packages, report):
    control, status, history = (report / name for name in ("control", "status", "history"))
    for directory in (control, status, history):
        directory.mkdir(mode=0o700)
    log = report / "daemon.log"
    failed = {}
    with running([kernox, "daemon", control, TRUST, status, history], report / "daemon.out", log) as daemon:
        wait_ready(daemon, log, "Kernox daemon ready")
        for rule, package in packages.items():
            try:
                command(kernox, "load", control, package, timeout=65)
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                failed[rule] = str(error)
        rules = command(kernox, "rules", status)
        (report / "rules.txt").write_text(rules)
        enabled = {line.split("  ·  ", 1)[0] for line in rules.splitlines()
                   if line.endswith("  ·  Enabled")}
        try:
            pid = probe("ordinary", 0, report)
            time.sleep(0.1)
            snapshot = command(kernox, "dashboard", status, "--snapshot")
            (report / "dashboard.tsv").write_text(snapshot)
            for line in snapshot.splitlines():
                fields = line.split("\t")
                if fields[0] in ("alert", "signed-alert") and len(fields) > 6 and fields[6] == str(pid):
                    failed[fields[2]] = "benign loopback workload produced an alert"
            coverage = next((line.split("\t")[2:] for line in snapshot.splitlines()
                             if line.startswith("coverage\t")), [])
            if coverage != ["0", "0", "0", "0"]:
                raise RuntimeError("dashboard reports a coverage gap during the benign workload")
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            for rule in packages:
                failed.setdefault(rule, str(error))
    for rule in ALERTS:
        if rule not in enabled:
            failed.setdefault(rule, "rule not verified and enabled")
    return failed


@contextmanager
def mock_libvirt(report):
    # Hide real runtime sockets inside the test process's mount namespace.
    if Path("/var/run").resolve() != Path("/run"):
        raise RuntimeError("legacy libvirt test requires /var/run to resolve to /run")
    view = report / "mock-run"
    (view / "libvirt").mkdir(parents=True)
    os.unshare(os.CLONE_NEWNS)
    command("mount", "--make-rprivate", "/")
    command("mount", "--bind", view, "/run")
    try:
        with ExitStack() as listeners:
            for path in LIBVIRT.values():
                server = listeners.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
                server.bind(path)
                server.listen(16)
            yield
    finally:
        command("umount", "/run")
        for path in view.rglob("*"):
            if path.is_socket():
                path.unlink()


def check_prevention(guard, rule, package, report):
    targets = []
    unavailable = []
    for target in PREVENTION[rule]:
        try:
            probe(target[0], 0, report)
        except RuntimeError as error:
            unavailable.append(str(error))
        else:
            targets.append(target)
    if not targets:
        raise BaselineUnavailable("; ".join(unavailable))
    # tempfile names can contain underscores, which the guard rejects in a scope.
    scope = CGROUPS / f"kernox-protect-vm-{rule}-{os.urandom(6).hex()}"
    scope.mkdir(mode=0o700)
    nested = scope / "nested"
    log, audit = report / f"{rule}.log", report / f"{rule}.jsonl"
    mode = "--protect-afalg" if rule == "afalg-deny" else "--protect-feature"
    expected = {}
    try:
        with running([guard, mode, scope.name, package], audit, log) as child:
            wait_ready(child, log, f"Enforcing {rule} ")
            nested.mkdir()
            for operation, field, value in targets:
                probe(operation, 0, report)
                for boundary in (scope, nested):
                    pid = probe(operation, errno.EACCES, report, boundary)
                    expected[pid] = (field, value)
            for look_alike in ("ordinary", *LOOK_ALIKES.get(rule, ())):
                probe(look_alike, 0, report, nested)
        if child.returncode != 0 or "Policy shutdown: 0 audit records dropped, 0 scope lookup errors" not in log.read_text():
            raise RuntimeError(f"guard shutdown or audit coverage failed. See {log.name}")
        decisions = [json.loads(line) for line in audit.read_text().splitlines()]
        for event in decisions:
            pid = event["pid"]
            if event["rule_id"] != rule or event["decision"] != "deny" or pid not in expected:
                raise RuntimeError(f"unexpected audit record in {audit.name}")
            field, value = expected.pop(pid)
            if event[field] != value or not event["cgroup_id"]:
                raise RuntimeError(f"wrong audit operation or scope in {audit.name}")
        if expected:
            raise RuntimeError(f"missing deny records in {audit.name}")
        for operation, _, _ in targets:
            probe(operation, 0, report, nested)
    finally:
        if nested.exists():
            nested.rmdir()
        scope.rmdir()
    if unavailable:
        raise BaselineUnavailable("; ".join(unavailable))
    return len(decisions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", action="store_true", help="run on the host using already available kernel features")
    parser.add_argument("release", type=Path, help="extracted unified release or checkout with signed unified bundles")
    args = parser.parse_args()
    if os.geteuid() != 0 or platform.machine() != "x86_64":
        sys.exit("Run with sudo on x86-64 Linux.")
    if not args.host and subprocess.run(
        ["systemd-detect-virt", "--vm", "--quiet"], check=False,
    ).returncode:
        sys.exit("Use a disposable VM or pass --host to run the scoped test on this machine.")
    if not TRUST.is_file() or not (CGROUPS / "cgroup.controllers").is_file():
        sys.exit("Install the unified release first and use cgroup v2.")
    release = args.release.resolve(strict=True)
    if release.is_relative_to("/run"):
        sys.exit("Use a release or checkout outside /run.")
    kernox = release / "build/kernox"
    guard = release / "build/kernox-ktls-guard"
    alerts_dir, prevention_dir = release / "bundles", release / "prevention-bundles"
    if not alerts_dir.exists() and not prevention_dir.exists():
        unified = release / "bundle-output" / "unified"
        alerts_dir, prevention_dir = unified / "alerts", unified / "prevention"
    if not all(directory.is_dir() for directory in (alerts_dir, prevention_dir)) or not (
        os.access(kernox, os.X_OK) and os.access(guard, os.X_OK)
    ):
        sys.exit("Use the extracted unified Kernox release with alert and prevention bundles.")

    def interrupt(_signal, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    os.umask(0o077)
    report = Path(tempfile.mkdtemp(prefix="kernox-vm-", dir="/tmp"))
    print(f"Test report: {report}", flush=True)
    mode = "host" if args.host else "vm"
    (report / "environment.txt").write_text(f"{command(kernox, '--version')}Kernel {os.uname().release}\nMode {mode}\n")
    results = {}
    alerts = select_packages(alerts_dir, (kernox, "verify-package", TRUST), ALERTS, report)
    try:
        failed = check_alerts(kernox, alerts, report)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        failed = dict.fromkeys(ALERTS, str(error))
    for rule in ALERTS:
        results[rule] = f"FAIL {failed[rule]}" if rule in failed else "PASS attached, benign loopback quiet"

    prevention = select_packages(
        prevention_dir, (guard, "--verify-package", TRUST), PREVENTION, report,
    )
    for rule in PREVENTION:
        try:
            if rule not in prevention:
                raise RuntimeError("rule not verified")
            if args.host:
                missing = [module for module in HOST_MODULES.get(rule, ())
                           if not (Path("/sys/module") / module).is_dir()]
                if missing:
                    raise BaselineUnavailable(f"kernel features unavailable on host: {', '.join(missing)}")
            with ExitStack() as environment:
                if rule == "libvirt-ro-deny":
                    environment.enter_context(mock_libvirt(report))
                denies = check_prevention(guard, rule, prevention[rule], report)
        except BaselineUnavailable as error:
            results[rule] = f"BLOCKED baseline not available: {error}"
        except (KeyError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            results[rule] = f"FAIL {error}"
        else:
            results[rule] = f"PASS {denies} audited denies, out-of-scope and benign controls allowed, rollback verified"

    summary = "\n".join(f"{rule}: {result}" for rule, result in results.items()) + "\n"
    (report / "results.txt").write_text(summary)
    print(summary, end="")
    return int(any(not result.startswith("PASS ") for result in results.values()))


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--probe":
        worker(sys.argv[2], sys.argv[3])
    else:
        try:
            sys.exit(main())
        except KeyboardInterrupt:
            sys.exit(130)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            sys.exit(f"Rule test could not finish: {error}")
