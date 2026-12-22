# Contributing to Kernox

Keep changes focused and include the checks you ran. For a new rule, put the
source and evidence notes under `detections/<CVE-ID>/`. Cite the relevant
advisory, describe the exact kernel signal, and list the hooks, kernel features,
and known gaps. Keep observations and possible interpretations distinct in the
signed metadata. [Signed eBPF rule guide](detections/ebpf-alerts.md)

Include a positive fixture based on documented evidence and benign look-alikes
that produce zero alerts. Run `make -j4 test dashboard-test` and report whether
you verified a synthetic match, live attachment, or live alert delivery.

Keep signing keys, local bundles, build outputs, and saved alert history out
of submissions. Production signing is a separate maintainer step.
