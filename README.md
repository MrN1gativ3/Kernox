<p align="center">
  <img src="./assets/kernox.png" alt="Kernox" width="100%">
</p>

<p align="center"><strong>Runtime protection. Beyond patching.</strong></p>

Kernox is an alert-only Linux eBPF monitor with a local desktop dashboard.
It loads signed detection bundles and restores the approved set on restart.

## Install

On Fedora, install the build dependencies, build as your regular user, then
install the application.

```sh
sudo dnf install gcc make clang libbpf-devel openssl-devel pkgconf-pkg-config \
    kernel-headers glibc-devel glib2-devel gnupg2 diffutils python3 gtk4-devel
./build.sh
```

Download and unpack the maintainer-signed release bundles, then verify the
maintainer's public-key fingerprint through a trusted channel. The public
key can be distributed separately from the release bundles. The installer uses the invoking account’s primary Linux group for read-only dashboard access. The first install with bundles
configures trust, starts the service immediately, and syncs the verified rules. Kernox stays disabled at boot.

```sh
sudo ./install.sh /path/to/verified-maintainers.gpg
kernox-dashboard
```

Run the installer from the extracted release directory. It automatically
loads every approved package under `./bundles`. Each package contains the
released manifest, signature, and eBPF object. Kernox verifies the released
signatures before attaching rules and restores up to 16 approved bundles on
restart. Enforcement packages are excluded.

Once the key is configured, run `sudo ./install.sh` to update and enable the
shipped and previously approved rules. For packages in a different directory,
use `sudo ./install.sh --bundles /path/to/signed-bundles`.

If the dashboard cannot connect, check group membership and
`systemctl status kernox.service`. For signature or attachment failures, run
`sudo journalctl -u kernox.service -n 50`.

On GNOME Shell 51, the Kernox panel menu can open or quit the dashboard and
hide the icon. Its enabled-rule count refreshes automatically. Installation
tries to enable the extension for the invoking desktop user. If GNOME has
yet to discover the extension, sign out and back in, then enable **Kernox
Panel** in Extensions. Uninstall removes the system extension.

## Synthetic tests

```sh
python3 tests/sensors.py --cves
python3 tests/sensors.py --dashboard
```

The script uses disposable keys and a test daemon. It exercises synthetic
matches and benign look-alikes per CVE candidate. The dashboard option opens
a separate GTK window connected to the synthetic daemon. Close it to end the test. See the [detection catalog](detections/README.md) for rule coverage.

## Alert history

The service retains its 16 most recent alerts in `/var/lib/kernox/alerts.v1`.
The dashboard restores them after a restart. Routine telemetry is kept only
in the running daemon’s recent events buffer.

## Update or uninstall

After rebuilding, run `sudo ./install.sh`. To remove the application, run
`sudo ./uninstall.sh`. Trust settings, approved bundles, and alert history are retained.

Maintainers can build a [verified release archive](packaging/README.md).
