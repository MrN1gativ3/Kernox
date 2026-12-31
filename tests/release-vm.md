# Test all 12 Kernox release rules

Use a disposable x86-64 Fedora VM with cgroup v2, BTF, BPF LSM, and
Python 3.12 or later. Verify the release checksum and install the unified
application archive in the VM so its public key and prevention approvals are
available. Leave the prevention toggles off throughout the test.

From the Kernox source checkout on that VM, point the test at the extracted
unified release directory containing the prebuilt binaries and both bundle sets.

```sh
sudo python3 tests/release-vm.py /path/to/extracted/Kernox
```

The script uses a temporary alert daemon, dedicated test cgroups, and a private
mock libvirt socket. It stops its own guards and removes its test cgroups on
exit. It reads the installed trust and approvals without updating them.

| Prevention rule | Operations expected to be blocked inside the scope |
| --- | --- |
| AF_ALG | Open an ordinary crypto socket |
| L2CAP | Open an ordinary Bluetooth socket |
| libvirt read-only | Connect to mock read-only sockets at the current and legacy paths |
| PPPoE | Open an ordinary PPPoE socket |
| TCP filters | Attach an accept-all IPv4 or IPv6 TCP filter |
| TUN/TAP | Create a temporary TUN or TAP device that is removed on close |

The same target operations must succeed outside the scope and after detach.
Each deny must have a matching audit record for the probe process. Plain TCP
and UDP must pass inside the scope. The TCP filter check also tests an allowed
UDP filter, and the libvirt check tests allowed mock sockets with different
names and paths. A request denied by the kernel before Kernox attaches marks
that case **BLOCKED** and the overall run exits nonzero.

The six alert rules must verify, attach, and stay quiet during the benign
loopback workload. `./build.sh test --prevention` exercises offline alert
positives and near misses. The VM checks cover the listed kernel operations.
They cannot establish an exhaustive false-positive or false-negative rate,
all secondary enforcement hooks, or exploit prevention.

The script prints a private report directory under `/tmp` with the summary,
dashboard snapshot, per-probe results, guard logs, and deny records.
