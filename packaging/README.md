# Build and package Kernox

## Fedora build requirements

```sh
sudo dnf install gcc make clang libbpf-devel openssl-devel pkgconf-pkg-config \
    kernel-headers glibc-devel glib2-devel gnupg2 diffutils python3 gtk4-devel
```

Install `systemd-devel` as well when building optional prevention.

## Build and sign

Use [build.sh](../build.sh) to compile the daemon, dashboard, and eBPF object.
Use [bundle.sh](../bundle.sh) to assemble a bundle under `bundle-output/`.

On the signing machine, a maintainer can prepare a signed, verified bundle:

```sh
./build.sh
./bundle.sh --sign "$SIGNER_FINGERPRINT" "$PUBLIC_KEYRING"
```

## Package a release

Run from the built checkout with `PUBLIC_KEYRING` set to the verified public
export. The release builder verifies the signed alert bundles and assembles
the install script and compiled application:

```sh
mkdir -p release-staging
python3 -B tools/kernox-release "$PUBLIC_KEYRING" bundle-output/signatures \
  "release-staging/Kernox-$(build/kernox --version | cut -d ' ' -f 2)-beta-$(uname -m).tar.gz"
```

The release includes one alert-only rule for kTLS privilege correlation.
A match describes a possible privilege escalation and requires investigation.

The archive excludes verification keys, signing material, and test files.
Distribute the public verification key through the official Kernox channel
and provide a trusted way to confirm its fingerprint. Keep the private key
on the signing machine. The script never publishes an archive.

Build and verify the optional prevention bundle on the signing machine:

```sh
./build.sh --prevention
./bundle.sh --prevention --sign "$SIGNER_FINGERPRINT" "$PUBLIC_KEYRING"
```

The current outputs are `bundle-output/signatures` and
`bundle-output/prevention`. A successful rebuild archives the previous
output under `bundle-archive/`. You can use one PGP signing key for both
bundles by explicitly approving its public key for both purposes.
See the [prevention guide](../detections/CVE-2026-145930/enforcement/prevention.md).
