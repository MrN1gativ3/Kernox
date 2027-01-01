# Build and package Kernox

## Build requirements

Use your distribution's package manager to install a C compiler, GNU Make,
Clang with the BPF target, pkg-config, Python 3, GnuPG, and diffutils. Install
the C library and Linux userspace headers, plus development files for libbpf,
OpenSSL, GLib, and GTK 4 or GTK 3. The dashboard build uses
`glib-compile-resources`.

Include the libsystemd development files when building optional prevention.
Build for a CPU architecture and userspace compatible with your release
targets.
Build and test as a regular user with `./build.sh` and `./build.sh test`.
The current daemon build requires libbpf 1.5 or newer.

## Package a release

Review and merge the release commit, update the version in
[`src/version.h`](../src/version.h), and create a matching version tag on that
commit. Restrict who can modify the release workflow or create version tags.
The tagged GitHub workflow builds the rule catalog and creates the release
attestations using the workflow identity.

To check the build locally, run:

```sh
./release.sh prepare
```

The local prepare step builds and tests Kernox. The tagged workflow performs
the attestation and packages the outputs. Download the workflow artifact
`kernox-release-assets` and publish the matching files as GitHub release assets
after acceptance testing.

- `kernox-VERSION-ARCH.tar.gz` contains prebuilt Kernox, the installer, and
  the attested alert and scoped prevention rules.
- `kernox-VERSION-ARCH-rules.tar.gz` contains the attested alert rules for
  `kernox-manage update`.
- `kernox-VERSION-ARCH-module-policies.tar.gz` contains optional boot policies.
- `kernox-release.attestation.jsonl` verifies the release archives against
  the release workflow before installation.
- `kernox-VERSION-ARCH-SHA256SUMS` lists the SHA-256 of both archives. Make it
  available from a trusted release channel.

One attested catalog covers the rule manifests. The application archive
includes prevention profiles. The standalone rule update remains alert-only.
See the [scoped prevention guide](../detections/scoped-prevention.md) for
approval and validation.

Increase the manifest version when a rule changes so installed Kernox can
replace it. Before publishing, verify the archives and test a clean install,
rule update, and rollback on representative Linux VMs. Refresh Sigstore roots
through the trusted GitHub CLI before importing a release after root rotation.
