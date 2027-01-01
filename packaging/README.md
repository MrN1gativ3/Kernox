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

Set `SIGNER_FINGERPRINT` to the full fingerprint of the signing key and
`PUBLIC_KEYRING` to its verified public export. Set the release version in
[`src/version.h`](../src/version.h), then run this on the signing machine.

```sh
./release.sh
```

The script builds and tests Kernox, signs and verifies the alert bundles, and
writes three assets to `release-staging/`. Upload all three from the same build.
To package bundles that have already been signed, use
`./build.sh release "$PUBLIC_KEYRING"`.

- `kernox-VERSION-ARCH.tar.gz` contains prebuilt Kernox, the installer, and
  the signed rules and public key.
- `kernox-VERSION-ARCH-rules.tar.gz` contains those signed alert rules for
  `kernox-manage update`.
- `kernox-VERSION-ARCH-SHA256SUMS` lists the SHA-256 of both archives. Make it
  available from a trusted release channel.

Use `./release.sh --with-prevention` to build a release with alert rules and
scoped prevention profiles covered by a single catalog signature. The
application archive includes the prevention profiles. The standalone update
asset remains alert-only.
See the [scoped prevention guide](../detections/scoped-prevention.md) for
approval and validation.

Increase the manifest version when a rule changes so installed Kernox can
replace it. Before publishing, test the application archive and rule asset on
Linux VMs representative of your targets. Keep the private signing key on the
signing machine. The packaged installer reuses existing host trust during an
upgrade, so a signer rotation requires a separate trust update.
