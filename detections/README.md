# Detection catalog

| Entry | Coverage |
| --- | --- |
| [Dirty Wrap](CVE-2026-145930/README.md) | kTLS setup telemetry and optional same-process privilege correlation. Separate kernel exposure assessment. |
| [Copy Fail](CVE-2026-31431/README.md) | Signed-policy candidate for scoped `AF_ALG` denial. Its audit records report policy decisions. |
| [Ubuntu exposure catalog](exposure.tsv) | Fifteen Canonical advisory entries for Ubuntu 26.04 from October through December 2026. Ten PHP fixed-version checks, five pending QEMU or Cockpit assessments. |

## Kernel integrity vulnerabilities

| Family | Affected feature | Kernox coverage |
| --- | --- | --- |
| [Copy Fail, CVE-2026-31431](https://access.redhat.com/security/vulnerabilities/RHSB-2026-002) | Kernel AEAD through `AF_ALG` | Scoped prevention candidate. Legitimate `AF_ALG` use can produce the same policy audit. |
| [Dirty Frag, CVE-2026-43284 and CVE-2026-43500](CVE-2026-43284/README.md) | IPsec ESP and RxRPC | Separate signed boot policies restrict the affected modules. No verified CVE-specific runtime signal. |
| [Fragnesia, CVE-2026-46300](CVE-2026-43284/README.md) | IPsec ESP | Covered by the optional ESP boot policy. No verified CVE-specific runtime signal. |
| [Dirty Wrap, CVE-2026-145930](https://access.redhat.com/security/vulnerabilities/RHSB-2026-024) | Software kTLS | Scoped kTLS setup block and a separate privilege-correlation alert. The alert reports a possible escalation. Neither establishes CVE attribution. |

Select scopes based on a workload's actual kernel interfaces. Ordinary TCP,
userspace TLS, and the presence of a network manager are insufficient to
infer a dependency on kTLS, `AF_ALG`, IPsec, or RxRPC. No service is implicitly
whitelisted by process name.

Run `kernox-exposure` to see the package results as JSON lines. To use the source catalog before installation, run `./tools/kernox-exposure --catalog detections/exposure.tsv`. These read-only checks assume official Ubuntu packages. A version result cannot establish service restart state or exploitation. Pending assessments report inventory and vendor status. [Canonical PHP notice](https://ubuntu.com/security/notices/USN-9185-1) · [Follow-up correction](https://ubuntu.com/security/notices/USN-9185-2)

The available virtualization inventory cannot distinguish guest-to-host exploitation from legitimate operations. There is no virtualization runtime alert in this catalog.

[Vendor journal diagnostics](vendor-diagnostics.md) accepts reviewed signed exact-match rules. There are no verified production rules in this catalog yet.

See [signed eBPF alert rules](ebpf-alerts.md) to add an observation and correlation rule without changing the daemon.
