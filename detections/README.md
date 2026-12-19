# Detection catalog

| Entry | Coverage |
| --- | --- |
| [Web service shell execution](web-shell/README.md) | Successful shell exec with a matching direct web-service parent. Generic behavioral alert. |
| [Dirty Wrap](CVE-2026-145930/README.md) | kTLS setup telemetry and optional same-process privilege correlation. Separate kernel exposure assessment. |
| [Ubuntu exposure catalog](exposure.tsv) | Fifteen Canonical advisory entries for Ubuntu 26.04 from October through December 2026. Ten PHP fixed-version checks, five pending QEMU or Cockpit assessments. |

Run `kernox-exposure` to see the package results as JSON lines. To use the source catalog before installation, run `./tools/kernox-exposure --catalog detections/exposure.tsv`. These read-only checks assume official Ubuntu packages. A version result cannot establish service restart state or exploitation. Pending assessments report inventory and vendor status. [Canonical PHP notice](https://ubuntu.com/security/notices/USN-9185-1) · [Follow-up correction](https://ubuntu.com/security/notices/USN-9185-2)

The available virtualization inventory cannot distinguish guest-to-host exploitation from legitimate operations. There is no virtualization runtime alert in this catalog.

[Vendor journal diagnostics](vendor-diagnostics.md) accepts reviewed signed exact-match rules. There are no verified production rules in this catalog yet.

See [signed eBPF alert rules](ebpf-alerts.md) to add an observation and correlation rule without changing the daemon.

[Kernel fault candidates](kernel-fault-candidates.md) are available for review on KASAN-enabled kernels.
