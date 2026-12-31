# Signed eBPF kernel fault signatures

These are alert-only eBPF rules. They attach to the x86-64
`exceptions:page_fault_kernel` tracepoint. The match happens in the kernel
using the faulting address, instruction pointer, and consecutive stack frames.
The daemon uses the signed rule's description and forwards matches through the
regular dashboard alert path.

| CVE | Observed kernel path |
| --- | --- |
| CVE-2026-53034 | UNIX socket protocol fault through sockmap update. [Ubuntu advisory](https://ubuntu.com/security/CVE-2026-53034) |
| CVE-2026-74335 | IDR fault through BPF task lookup. [Ubuntu advisory](https://ubuntu.com/security/CVE-2026-74335) |
| CVE-2026-98941 | ext4 completion fault through the conversion worker. [Ubuntu advisory](https://ubuntu.com/security/CVE-2026-98941) |
| CVE-2026-99141 | ftrace graph-print fault through the trace sequence reader. [Ubuntu advisory](https://ubuntu.com/security/CVE-2026-99141) |
| CVE-2026-99179 | watch queue fault through key-permission notification. [Ubuntu advisory](https://ubuntu.com/security/CVE-2026-99179) |

Each object contains the symbols and fault address from its advisory. The new
loader verifies the object and resolves built-in text ranges using the running
kernel's privileged symbol table. It then sets those ranges before loading the
object. Missing tracepoints, missing symbols, insufficient access, and unsupported
architectures fail attachment. The rules require usable kernel stack unwinding.
The journal-only Intel Xe and IDPF rules are outside this eBPF set.

## Build, load, and check

On the signing machine:

```sh
./build.sh
./build.sh bundle --ebpf-faults --sign "$SIGNER_FINGERPRINT" "$PUBLIC_KEYRING"
```

Install the updated daemon with `sudo ./manage.sh install` if trust is already
configured, or pass the verified public keyring for a fresh install. Verify
and load the five packages:

```sh
sudo ./manage.sh load --check bundle-output/fault-signatures
sudo ./manage.sh load bundle-output/fault-signatures
./manage.sh status
```

Expect five **Signed alert** entries in **Alert rules**, in addition to any approved
rules already active. This count is independent of whether any fault matched.
Neither KASAN nor a journal watcher is required for these five signatures.
To package them with the existing signed alerts, use
`./build.sh release --ebpf-faults "$PUBLIC_KEYRING"`. This archive includes
eBPF alert bundles and omits journal rules and prevention policies.

## Verification limits

Disposable-signed objects attached together on Fedora
`7.3.6-300.fc45.x86_64` in a QEMU guest. Ordinary loopback userspace TLS and
kTLS both returned HTTP 200 with zero alerts. Match logic is exercised with
synthetic stacks. A live positive CVE fault has not been reproduced or verified.
A match is a potential advisory-consistent fault. Fixed kernels may retain the
same symbols, and a fatal fault can prevent an event from reaching the dashboard.
