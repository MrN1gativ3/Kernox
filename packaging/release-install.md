# Install Kernox

Use this prebuilt archive on a Linux host with a matching CPU architecture and
compatible runtime libraries. The packaged installer uses systemd. Kernox also
needs Python 3, GitHub CLI with attestation support, libbpf, OpenSSL, and the GTK major version used for the
release. Kernel rules require BTF and their specific hooks. Desktop prevention
controls also need Polkit and a desktop agent.

The installer uses APT or DNF, when available, to install missing utilities
and libraries from the configured repositories. On other systems, install
the reported dependencies with your package manager before retrying. If an
archive requires a library version your distribution does not provide, use
an archive built for that system or build from source.

## Verify the release

Download the application archive for your CPU architecture and the release
proof `kernox-release.attestation.jsonl`. Install a current GitHub CLI in
`/usr/bin/gh`. If your system package lacks `gh attestation trusted-root`,
use the [official GitHub CLI package repository](https://github.com/cli/cli/blob/trunk/docs/install_linux.md#recommended-official).
From the download directory, run these commands as
your regular user before extracting or invoking the installer.

```sh
roots=$(mktemp)
gh attestation trusted-root --hostname github.com > "$roots"
archive=kernox-VERSION-ARCH.tar.gz
gh attestation verify "$archive" --bundle kernox-release.attestation.jsonl \
  --custom-trusted-root "$roots" --repo MrN1gativ3/Kernox \
  --cert-identity-regex '^https://github[.]com/MrN1gativ3/Kernox/[.]github/workflows/release[.]yml@refs/tags/v[0-9]+[.][0-9]+[.][0-9]+(-[A-Za-z0-9.-]+)?$' \
  --deny-self-hosted-runners
```

After the verification command succeeds, extract the archive into a fresh
directory. Pass the independently obtained roots to the installer.

```sh
tar -xzf "$archive"
sudo ./Kernox/manage.sh install --attestation-roots "$roots"
rm -f -- "$roots"
```

Open **Kernox** from the app menu and check **Alert rules**. The installer
stores the verification roots locally. It starts the service and loads the
attested rules. Kernox stays
disabled at boot. The installer enables the panel icon by default for the
installing user on GNOME Shell 51. Sign out and back in if the icon has yet to
appear. If scoped prevention profiles are included, review their workload
scope before enabling them in **Prevention rules**.

## Update

For a rule update, check the separate `*-rules.tar.gz` asset against the
release checksum and pass the archive directly to Kernox.

```sh
sudo kernox-manage update ~/Downloads/kernox-VERSION-ARCH-rules.tar.gz
```

The update uses the installed verification roots. A newer attested rule can briefly
restart the alert service. The previous approved set is restored if attachment
fails. The standalone archive updates alert rules.

For an application update, repeat the release verification and install steps.
For this transition, test on a clean VM. Existing installations with legacy
trust settings require a separate migration.

## Status and removal

- `kernox-manage status` shows the running rules.
- `sudo kernox-manage status --signatures` checks stored bundles.
- `sudo kernox-manage start` starts the service after a reboot.
- `sudo kernox-manage uninstall` removes the app and keeps local data.
- `sudo kernox-manage uninstall --purge` also removes installed trust, approved
  bundles, configuration, and alert history.
