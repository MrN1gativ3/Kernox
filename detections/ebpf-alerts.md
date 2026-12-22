# Signed eBPF alert rules

New rules can use the shared `kernox-alert-v1` ABI and `alert` mode. Put the
probe and rule conditions together in a BPF object. The daemon verifies the
signed manifest and digest, attaches the permitted observation hooks, and
forwards matches to the alert history and dashboard. The daemon does not need
a new event parser for each rule. Existing package ABIs remain supported.

## Object contract

- Use one to eight `tracepoint/`, `fentry/`, or `fexit/` programs. Each hook
  must be available on the running kernel. Enforcement program and attach types
  are outside this ABI.
- Define an `events` ring buffer and two zero-initialized 64-bit counters in
  `.bss`, in the order dropped records, then evidence collection errors.
- Emit the fixed `struct alert_event` in [alert_event.h](../src/alert_event.h)
  only on a rule match. Use a kernel monotonic timestamp and a nonzero evidence
  code. The process identity may be zero where the hook cannot identify a task.
  The daemon takes the source ID from the verified manifest.
- A rule can append the fixed `struct process_context` in `src/process_context.h`
  immediately after its alert record. `src/process_context.bpf.h` captures the
  current task and parent names, parent PID, and CPU at the hook. This carries
  kernel task names and excludes argv, environment, and executable paths.
  Upgrade the daemon and dashboard before deploying objects with this trailer.
- Correlate across hooks in bounded, unpinned maps if the rule needs state.
  Age out stale observations, account for loss, and distinguish PID reuse where
  relevant. Reattaching starts with new maps.

Trusted maintainers must review the BPF code for read-only observation,
bounded resource use, and signal validity before signing. Signature
verification authenticates the maintainer and object bytes. The tracing hook
allowlist is not an independent guarantee about every helper call.

## Build and verify

The [test probe](../tests/alert_fixture.bpf.c) illustrates the object contract.
It is a harmless ABI fixture with no CVE attribution. For a reviewed production
rule, compile its object and package it under a new ID. Supply the observed condition and potential interpretation as two single-line printable ASCII fields, up to 128 characters each. Both are in the signed manifest and render as plain text in the dashboard. Bump the package version when changing either field:

```sh
sh tools/prepare-package.sh build/rule.bpf.o bundle-output/my-rule kernox-alert-v1 my-rule 1 alert \
    "Observed condition backed by runtime evidence." \
    "Potential consequence. Explain what a benign match could look like."
bundle=bundle-output/my-rule
gpg --local-user "$MAINTAINER_FINGERPRINT" --detach-sign \
    --output "$bundle/manifest.sig" "$bundle/manifest"
./build/kernox verify-package /path/to/alert-maintainers.gpg "$bundle"
```

Keep the release private key on the signing machine. Document what each
evidence code establishes and test a confirmed positive and benign look-alikes
before claiming CVE coverage. Use the [operator guide](../README.md) to sync
the bundle. Update the daemon and dashboard together for the shared alert
record format.
