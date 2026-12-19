# Kernox v0.1.0

Kernox's first public release is a single-host, alert-only Linux monitoring prototype.

- The libbpf daemon verifies OpenPGP-signed detection manifests and their eBPF object digests before attaching a batch. The daemon keeps already active detections when a new batch fails.
- The first entry provides kTLS setup telemetry and optional generic privilege-change correlation. It does not attribute activity to Dirty Wrap. Vendor exposure guidance and the one-shot file-integrity check are separate.
- The GTK console presents alerts and a read-only Rules view. Administrators can suspend or resume a verified rule through the control socket. The optional desktop launcher and GNOME Shell 51 panel extension open the console as the current user.
- Blocking is disabled in this release. Rule suspension disables detection and discards undrained records for that rule. Re-enabling attaches the verified sensor with fresh kernel correlation state.

See the [README](README.md) for Fedora build dependencies, signing and loading, dashboard installation, and benign loopback validation. Start with `make`, `make dashboard`, and `make test dashboard-test`.
