# Install Kernox

Use this prebuilt archive on a Linux host with a matching CPU architecture and
compatible runtime libraries. The packaged installer uses systemd. Kernox also
needs Python 3, GnuPG, libbpf, OpenSSL, and the GTK major version used for the
release. Kernel rules require BTF and their specific hooks. Desktop prevention
controls also need Polkit and a desktop agent.

The installer uses APT or DNF, when available, to install missing utilities
and libraries from the configured repositories. On other systems, install
the reported dependencies with your package manager before retrying. If an
archive requires a library version your distribution does not provide, use
an archive built for that system or build from source.

## Verify the release

Download the application archive for your CPU architecture, the matching
`-SHA256SUMS` file, and its `.sig` file. Obtain the public verification
keyring separately and confirm its full fingerprint with the maintainer
through a trusted channel. Run these commands as your regular user before
extracting the archive or invoking the installer.

```sh
keyring=/absolute/path/to/verified-public-keyring.gpg
base=kernox-VERSION-ARCH
archive="$base.tar.gz"
gpg --show-keys --fingerprint "$keyring"
gpgv --keyring "$keyring" "$base-SHA256SUMS.sig" "$base-SHA256SUMS" &&
  awk -v file="$archive" '$2 == file' "$base-SHA256SUMS" | sha256sum --check
```

Check that verification reports `OK` for the archive before extracting it
into a fresh directory. Pass the verified keyring on the first install.

```sh
tar -xzf "$archive"
sudo ./Kernox/manage.sh install "$keyring"
```

Open **Kernox** from the app menu and check **Alert rules**. The installer
stores the public keyring locally. It starts the service and loads the
verified rules. Kernox stays
disabled at boot. The installer enables the panel icon by default for the
installing user on GNOME Shell 51. Sign out and back in if the icon has yet to
appear. If scoped prevention profiles are included, review their workload
scope before enabling them in **Prevention rules**.

## Update

For a rule update, verify the separate `*-rules.tar.gz` asset using the same
steps with that filename as `archive`. Pass the archive directly to Kernox.

```sh
sudo kernox-manage update ~/Downloads/kernox-VERSION-ARCH-rules.tar.gz
```

The update uses the installed keyring. A newer signed rule can briefly
restart the alert service. The previous approved set is restored if attachment
fails. The standalone archive updates alert rules.

For an application update with the same keyring, verify and extract the
new archive and run `sudo ./Kernox/manage.sh install`. To switch an
installation from the earlier attested candidate to this keyring, use a clean
installation. Purging an existing installation deletes its trust settings,
approved rules, and saved alerts.

## Status and removal

- `kernox-manage status` shows the running rules.
- `sudo kernox-manage status --signatures` checks stored bundles.
- `sudo kernox-manage start` starts the service after a reboot.
- `sudo kernox-manage uninstall` removes the app and keeps local data.
- `sudo kernox-manage uninstall --purge` also removes installed trust, approved
  bundles, configuration, and alert history.
