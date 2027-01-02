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

Set an unused version in [`src/version.h`](../src/version.h). On the
signing machine, set `SIGNER_FINGERPRINT` to the full signing key fingerprint
and `PUBLIC_KEYRING` to its public verification keyring file. Run from the
reviewed release checkout with both variables exported.

```sh
./release.sh
```

This builds and tests Kernox, signs one rule catalog, and writes the
verified assets to `release-staging/kernox-VERSION-ARCH/`. To build and
test without signing, use `./release.sh prepare`.

Once you have tested the release, tag the exact source commit using the version
in `src/version.h` and attach the generated files to the matching GitHub Release.
Distribute the public verification keyring and its full fingerprint through a
trusted channel separately. Keep the private key on your signing machine.

- `kernox-VERSION-ARCH.tar.gz` contains prebuilt Kernox, the installer, and
  the signed alert and scoped prevention rules.
- `kernox-VERSION-ARCH-rules.tar.gz` contains the signed alert rules for
  `kernox-manage update`.
- `kernox-VERSION-ARCH-module-policies.tar.gz` contains optional boot policies.
- `kernox-VERSION-ARCH-SHA256SUMS` lists the SHA-256 of all three archives,
  and `kernox-VERSION-ARCH-SHA256SUMS.sig` is the detached signature.

One signed catalog covers the rule manifests. The application archive
includes prevention profiles. The standalone rule update remains alert-only.
See the [scoped prevention guide](../detections/scoped-prevention.md) for
approval and validation.

Increase the manifest version when a rule changes so installed Kernox can
replace it. Before publishing, verify the archives and test a clean install,
rule update, and rollback on representative Linux VMs.
