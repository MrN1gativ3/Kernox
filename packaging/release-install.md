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

Verify the application archive with its published `-SHA256SUMS` file before
extracting. Run the check from the directory containing both downloads and
confirm the application archive shows **OK**.

```sh
sha256sum --check --ignore-missing kernox-VERSION-ARCH-SHA256SUMS
```

From the extracted Kernox directory, run the installer. Open **Kernox** from the
app menu and check **Alert rules**.

```sh
sudo ./manage.sh install
```

The installer uses the release's bundled public verification material for a
fresh install. It starts the service and loads the signed rules. Kernox stays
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

The update uses the installed key. A newer signed rule version can briefly
restart the alert service. The previous approved set is restored if attachment
fails. The standalone archive updates alert rules.

For an application update, extract the new application archive and run
`sudo ./manage.sh install` from its Kernox directory to reuse the installed key.

## Status and removal

- `kernox-manage status` shows the running rules.
- `sudo kernox-manage status --signatures` checks stored bundles.
- `sudo kernox-manage start` starts the service after a reboot.
- `sudo kernox-manage uninstall` removes the app and keeps local data.
- `sudo kernox-manage uninstall --purge` also removes installed trust, approved
  bundles, configuration, and alert history.
