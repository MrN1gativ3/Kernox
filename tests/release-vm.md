# Test all 12 Kernox release rules

Use a disposable x86-64 Linux VM with cgroup v2, BTF, BPF LSM, and
Python 3.12 or later. Follow the [release verification and installation guide](../packaging/release-install.md)
so the VM has the release verification roots and prevention approvals.
Leave the prevention toggles off throughout the test.

From the Kernox source checkout on that VM, point the test at the extracted
unified release directory containing the prebuilt binaries and both bundle sets.

```sh
sudo python3 tests/release-vm.py /path/to/extracted/Kernox
```

The script uses a temporary alert daemon, dedicated test cgroups, and a private
mock libvirt socket. It stops its own guards and removes its test cgroups on
exit. It reads the installed trust and approvals without updating them.

## Run on the current host

Use the existing installation for trust and prevention approvals. From a
checkout containing the built engine and verified `bundle-output/unified/`
bundles, run:

```sh
sudo python3 tests/release-vm.py --host .
```

You can also pass an extracted unified release directory in place of `.`.
Host mode keeps temporary TUN/TAP devices in a private network namespace.
If a kernel module needed for a socket or device test is unavailable, the
script marks the case **BLOCKED** and skips that probe. The test leaves
installed services and prevention settings alone.

## Cases and reports

Run `./build.sh test` for the automated suite, or
`./build.sh test --prevention` to include the prevention regressions.

Run the six positive alert tests without sudo:

```sh
make cve-test
```

The tests print a result for each CVE and save the six synthetic alert records
in `build/alert-fixtures.tsv`. They use the signed loader with disposable keys
and a test daemon. The fault matcher also checks missing, wrong-order, and
neighboring stack frames. These checks verify the fixture matches and the
dashboard feed. A live positive requires an actual matching kernel event.

To see the six test alerts, run `make cve-preview` from your desktop session.
The isolated window opens on **Alerts**. Close the window to clean up the test
daemon. The installed dashboard and alert history stay separate.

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
loopback workload. The live checks cover the listed kernel operations.
They cannot establish an exhaustive false-positive or false-negative rate,
all secondary enforcement hooks, or exploit prevention.

The script prints a private report directory under `/tmp` with the summary,
dashboard snapshot, per-probe results, guard logs, and deny records. A
prevention profile's **PASS** line includes the number of audited denies.

## Linux host results

On one x86-64 host running Linux 7.3.6, ten of 12 rules passed their live
checks. All six alert rules attached and stayed quiet under benign loopback
traffic. L2CAP, libvirt read-only, TCP filter, and TUN/TAP logged 14 audited
denies in total, allowed their benign and out-of-scope controls, and passed
rollback. AF_ALG and PPPoE were blocked by unavailable kernel baselines.
This run leaves live CVE attribution and exploit prevention unverified.
