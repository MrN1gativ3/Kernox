# Kernel fault candidates

These alert-only eBPF candidates look for a reported Kernel AddressSanitizer
(KASAN) access fault in two active kernel function contexts on the same task.
The rule also checks the access size and direction against the vendor's
published record. Evidence code 1 means those conditions matched. An alert is
evidence of a kernel fault consistent with the advisory. Attribution to a
particular exploit or actor requires additional evidence.

| Candidate | Vendor reference | Evidence under review |
| --- | --- | --- |
| CVE-2026-99513 | [Ubuntu NFS lock manager advisory](https://ubuntu.com/security/CVE-2026-99513) | Read fault in the blocked-lock retry path |
| CVE-2026-99362 | [Ubuntu NFS server advisory](https://ubuntu.com/security/CVE-2026-99362) | Write fault in the NFS reply path |
| CVE-2026-143152 | [Ubuntu TCP receive advisory](https://ubuntu.com/security/CVE-2026-143152) | Read fault in the software kTLS receive path |

Build them with `make fault-rules`. Follow the [signed rule guide](ebpf-alerts.md)
to prepare a candidate bundle from `build/fault-rules/RULE_ID/sensor.bpf.o`.
For maintainer review, use a candidate rule ID such as
`candidate-CVE-2026-99513`. Production signing is separate.

These probes require a KASAN-enabled kernel and BTF for the five fentry/fexit
attachments. A compiler can inline, rename, or remove the functions, and a
kernel can omit the relevant module or BTF. Kernox rejects a bundle when one
attachment fails. Faults outside the profiled path or with different access
sizes can be missed. An unrelated fault inside the matched function contexts
can look the same. Tests cover the matching predicate with synthetic evidence
and look-alikes. Live attachment and positive capture remain unverified.
