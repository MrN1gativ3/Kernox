# Install Kernox from this archive

Use a host compatible with the release's Linux distribution and CPU
architecture. On Fedora the installed tools require systemd, Python 3, GnuPG,
libbpf, OpenSSL, and the GTK major version used to build the dashboard.
The host also needs kernel BTF and the hooks required by the signed rules.

Obtain the maintainer's public verification key separately and confirm its
full fingerprint through a trusted channel. The installer uses the invoking account’s primary Linux group for read-only dashboard access. From the extracted Kernox
directory, run:

```sh
sudo ./install.sh /path/to/verified-maintainers.gpg
kernox-dashboard
```

The installer starts the service immediately and loads verified rules from the adjacent `bundles/` directory. Kernox stays disabled at boot. On a configured host, omit the keyring. Kernox verifies the release
bundles using the installed trust configuration. To update the installed binaries, restart the daemon, and restore the approved
alert rules enabled, use:

```sh
sudo ./install.sh
```

Remove the application with `sudo ./uninstall.sh`. The uninstaller retains
the trust configuration, approved bundles, and the latest 16 saved alerts.
