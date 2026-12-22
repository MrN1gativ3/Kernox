# Install Kernox from this archive

This release asset includes prebuilt Kernox and its signed alert bundles.
Use a Linux host compatible with its distribution and CPU architecture.

On Fedora the installed tools require systemd, Python 3, GnuPG,
libbpf, OpenSSL, and the GTK major version used to build the dashboard.
The host also needs kernel BTF and the hooks required by the signed rules.

Obtain the maintainer's public verification key separately and confirm its
full fingerprint through a trusted channel. The installer uses the invoking account’s primary Linux group for read-only dashboard access. From the extracted Kernox
directory, run:

```sh
sudo ./install.sh /path/to/verified-maintainers.gpg
kernox-dashboard
```

The installer starts the service immediately and loads verified rules from
the adjacent `bundles/` directory. Open **Rules** and check that the alert
rule is **Enabled**. Kernox stays disabled at boot.

This archive ships alert bundles. For optional prevention, use the
[source checkout install guide](https://github.com/MrN1gativ3/Kernox#install-both-alerting-and-prevention).

On a configured host, omit the keyring to reinstall the app and restore
approved rules:

```sh
sudo ./install.sh
```

To add signed rules while the service is running, use `sudo ./update.sh` for
the adjacent `bundles/` directory or pass a signed bundle or bundle directory
as its argument. The updater uses the installed keyring and keeps accepted
rules for restart. It skips copies already loaded and rejects conflicting
versions of existing rule IDs.

Use `sudo ./update.sh --check /path/to/signed-bundle` to verify the signature
and object digest before loading. A successful check identifies the rule,
version, and mode. Kernel attachment happens when you load the bundle.

Remove the application with `sudo ./uninstall.sh`. The uninstaller retains
the trust configuration, approved bundles, and the latest 16 saved alerts.
Use `sudo ./uninstall.sh --purge` to also delete installed trust, bundles,
configuration, and alert history.
