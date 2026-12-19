# Build and package Kernox

Use [build.sh](../build.sh) to compile the daemon, dashboard, and eBPF objects.
Use [build-bundles.sh](../build-bundles.sh) to build and prepare the bundle
manifests in a fresh directory under `build/`.

Maintainers can run the same bundle script with an explicitly selected
signing key to create a verified release archive:

```sh
./build-bundles.sh --sign "$MAINTAINER_FINGERPRINT" /path/to/verified-maintainers.gpg
```

The script signs and verifies the web-to-shell and kTLS privilege correlation
rules, then creates a prebuilt archive for the build machine's platform. Both
rules are alert-only and neither establishes exploitation of a specific CVE.
The three KASAN candidates remain unsigned and outside the release archive
until their live coverage is established.

The archive excludes verification keys, signing material, and test files.
Distribute the public verification key through the official Kernox channel
and provide a trusted way to confirm its fingerprint. Keep the private key
on the signing machine. The script never publishes an archive.
