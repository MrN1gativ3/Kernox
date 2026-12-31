# Scoped eBPF prevention bundles

These opt-in bundles deny a kernel operation before it completes within an
administrator-owned cgroup v2 subtree. The guard verifies the signed package
against the enforcement keyring and checks the exact LSM hook set before
attachment. It accepts one bundle per guard process. Existing LSM denials
take precedence.

| CVE | Deny within the protected scope | Coverage boundary |
| --- | --- | --- |
| [CVE-2026-53236](https://ubuntu.com/security/CVE-2026-53236) | Classic filter attachment to IPv4 and IPv6 TCP sockets | Existing filters and other filter APIs are outside this rule. UDP and ordinary TCP are allowed. |
| [CVE-2026-15268](https://access.redhat.com/security/cve/cve-2026-15268) | New stream connections to bound libvirt read-only socket names under `/run/libvirt/` and `/var/run/libvirt/` | Custom socket names, remote transports, and established connections are outside this rule. Check the actual libvirt socket layout. |
| [CVE-2026-81000](https://access.redhat.com/security/cve/cve-2026-81000) | TUN/TAP creation, opens, and queue attachment at the driver LSM hooks | Existing attached descriptors and virtual networking configured elsewhere are outside this rule. Keep approved VPN and VM services outside the deny scope. |
| [CVE-2026-68121](https://access.redhat.com/security/vulnerabilities/RHSB-2026-011) | Creation and connection of PPPoE sockets | Existing PPPoE sessions and PPPoE work initiated outside the scope remain available. |
| [CVE-2026-99239](https://access.redhat.com/security/cve/cve-2026-99239) | Creation, bind, and connection of Bluetooth L2CAP sockets | Radio-originated traffic and already-established sockets are outside this local control. |

The kernel makes decisions using the cgroup and operation. The guard emits
JSON audit records with the signed rule ID, monotonic time, cgroup ID, PID,
UID, and operation. Operation codes are 1 create, 2 open, 3 attach, 4 attach
queue, 5 connect, 6 bind, and 7 set socket option. A deny means the scoped
operation was blocked. Treat lookup failures and lost records as coverage
gaps. Install the vendor fixes to remediate the underlying vulnerabilities.

## Build and verify

```sh
./build.sh bundle --unified --sign "$SIGNER_FINGERPRINT" "$PUBLIC_KEYRING"
./build/kernox-ktls-guard --verify-package "$PUBLIC_KEYRING" \
  bundle-output/unified/prevention/tcp-filter-deny
```

The shared catalog is signed once and covers the alert and prevention
packages under `bundle-output/unified/`. Both use
`/etc/kernox/maintainers.gpg`. Install with prevention support once using
`sudo ./manage.sh install --with-prevention`. Explicitly approve the
desired profile with `sudo ./manage.sh load --prevention PACKAGE_DIR`.
Approval installs the verified bundle and records its ID in the
administrator-owned `/etc/kernox/prevention.allow`. The guard requires that
entry before every attachment. The **Prevention rules** panel then offers its toggle.

## Attach and roll back in a disposable Fedora VM

Use the [12-rule release acceptance test](../tests/release-vm.md) to check
all signed prevention profiles together with the six alert rules.

With BPF LSM, BTF, and cgroup v2 available, use one new empty, non-delegated
scope for the feature you intend to test:

```sh
sudo ./manage.sh load --prevention bundle-output/unified/prevention/tcp-filter-deny
sudo ./build/kernox-ktls-guard --protect-listed tcp-filter-deny
```

Wait for `Enforcing` before launching the chosen workload in the scope.
Place only the test child in the selected cgroup, then run it with the
ordinary privileges of the workload you are testing. Verify the feature request works outside the
scope, is denied inside it, and that unrelated operations still work.
Stop the foreground guard with **Ctrl+C** to detach all its hooks. Confirm
the same feature request succeeds again. To remove approval and its
dashboard toggle, run `sudo ./manage.sh revoke-prevention tcp-filter-deny`.
