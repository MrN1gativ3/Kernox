<p align="center">
  <img src="./assets/kernox.png" alt="Kernox" width="100%">
</p>

<p align="center"><strong>Runtime protection. Beyond patching.</strong></p>

Kernox is a Linux eBPF monitor with a local desktop dashboard. It loads signed
rules for kernel alerts and supports optional, workload-scoped prevention.

`build.sh` builds and packages Kernox. `manage.sh` installs it. After installation,
`kernox-manage` handles rule updates, status, and removal from any directory.

[Install](#install) · [Update](#update) · [Build](#build-from-source) ·
[Package a release](#package-a-release) · [Uninstall](#uninstall) ·
[Architecture](#architecture) · [Contributing](CONTRIBUTING.md)

## Install

Download the **application archive** for your Fedora version and CPU architecture
and its `-SHA256SUMS` file from the [official GitHub release](https://github.com/MrN1gativ3/Kernox/releases).
Check the archive against the published checksum from your download directory.

```sh
sha256sum --check --ignore-missing kernox-VERSION-ARCH-SHA256SUMS
```

Once the application archive shows **OK**, extract it and run this from the
`Kernox` directory.

```sh
sudo ./manage.sh install
```

The archive includes prebuilt binaries and the public verification material.
The installer verifies and loads the bundled rules, starts Kernox, and adds the
dashboard to the app menu. Open **Kernox** and check **Alert rules** for
**Enabled**. Kernox remains disabled at boot. [Runtime requirements](packaging/release-install.md)

A unified application archive also includes signed prevention profiles.
In **Prevention rules**, review the workload scope before enabling blocking.
The system prompts for administrator authentication. **Attached** confirms the
hooks are active for that cgroup. [Scope and validation guide](detections/scoped-prevention.md)

Each dashboard rule has a numeric ID above its title. Alerts show the same
number as the rule that fired. Hover over the ID to see the signed name used
by the CLI. The [rule catalog](detections/rule_catalog.h) records the built-in numbers.

## Update

**Rules only.** Download the separate `*-rules.tar.gz` asset, check it with the
release's `-SHA256SUMS` file, and pass the archive directly to the installed updater.

```sh
sudo kernox-manage update ~/Downloads/kernox-VERSION-ARCH-rules.tar.gz
```

Kernox verifies the rules against the installed public key. New rule IDs load
while the daemon is running. A higher signed version of an approved rule
restarts the alert service briefly. If the new set fails to attach, the
updater restores the previous set. Replacements require a higher manifest
version. This asset updates alerts, while scoped prevention uses the
[separate approval flow](detections/scoped-prevention.md).

**Application.** Check and extract the new application archive and run
`sudo ./manage.sh install` from its `Kernox` directory. The installer reuses
the trusted key and applies the bundled signed rules.

## Build from source

Install the [Fedora build requirements](packaging/README.md#fedora-build-requirements),
then build as a regular user.

```sh
./build.sh
```

To install a source build with publisher-signed rules, pass the rule archive
from the matching release to the installer.

```sh
sudo ./manage.sh install --bundles /path/to/kernox-VERSION-ARCH-rules.tar.gz /path/to/verified-public.gpg
```

For locally signed rules, the installer discovers `bundle-output/signatures/`
or `bundle-output/unified/` in the checkout.

## Create a detection

Place rule source under `detections/`. Use the
[signed eBPF alert rule guide](detections/ebpf-alerts.md) to define its stable ID,
observed evidence, and possible interpretation. Test benign look-alikes before
claiming CVE coverage. When a rule changes, increment its manifest version
before signing.

## Package a release

Set the release version in [src/version.h](src/version.h). On the signing
machine, set `SIGNER_FINGERPRINT` and `PUBLIC_KEYRING`, then run the release script.

```sh
./release.sh
```

The script builds and tests Kernox before signing and packaging. Use
`./release.sh --with-prevention` for a unified release with opt-in prevention.

Upload the **application archive**, **rule archive**, and **SHA-256 checksum file**
from `release-staging/` to the same GitHub release. The rule archive serves
existing installations.
[Maintainer packaging guide](packaging/README.md#package-a-release)

## Check status

```sh
kernox-manage status
sudo kernox-manage status --signatures
```

The signature view verifies the approved alert-only bundles and the
allowlisted prevention bundles separately. The prevention service state
indicates whether blocking is active. Use `kernox-manage status --events`
for recent events. If the service is stopped
after a reboot, run `sudo kernox-manage start`. For startup or attachment errors, see
`sudo journalctl -u kernox.service -n 50`. If the dashboard is disconnected,
check that the service is running and that your current session belongs to
the group selected at install. The installer uses the invoking account’s
primary group for dashboard access.

## Uninstall

Run `sudo kernox-manage uninstall` to remove the application and panel integration.
This keeps the installed trust settings, bundles, and saved alert history.

For a clean reinstall, run `sudo kernox-manage uninstall --purge`. This also deletes
the installed public keyrings, approved alert bundles, prevention bundle,
configuration, and alert history. Move workloads out of the prevention
cgroup before purging so it can be removed. Files in your source checkout
or downloads and entries in the system journal remain available.

## Run the passive network sensor

From a source build, run a 10-second capture on one Ethernet or loopback
interface. Replace `lo` with the interface you want to inspect.

```sh
sudo ./build/kernox-network lo 10
```

After installing, use `sudo kernox-network lo 10`. The optional duration
defaults to 5 seconds. Use an account with kernel BPF and packet-socket
permissions. The sensor runs on demand alongside the Kernox daemon and
prints one JSON summary. It counts inbound IPv4 and IPv6 TCP and UDP
packets, all IPv4 packets with IP header options, and the subset of those
that declare TCP.

The sensor keeps counters in the kernel and discards its private packet
copies. It changes no traffic and stores no payloads or addresses. Counters
describe packets visible at the interface, including input later rejected
by the network stack. IPv6 extension headers and more than two VLAN tags
are classified as other. IPv4 header options can occur in legitimate
traffic, so this is telemetry with no CVE verdict or dashboard alert.

## What Kernox monitors

- **Kernel activity.** Loaded eBPF rules observe supported kernel events and
  can correlate them into alerts. Signed rule descriptions distinguish the
  observation from what it may indicate.
- **Rule and alert status.** The native GTK dashboard shows recent alerts,
  captured evidence, verified rules, and attachment errors. The CLI also
  exposes recent telemetry and the inventory of loaded rules.
- **Advisory and integrity checks.** The exposure catalog compares supported
  packages against vendor advisories. The standalone integrity check compares
  a file with a trusted digest, for example `kernox integrity --sha256 "$trusted_digest" /path/to/file`.
  Both checks are separate from runtime CVE coverage.

## Architecture

```text
Signed bundle                 Installed maintainer public keyring
      |                                      |
      +--------> manage.sh load / kernox-sync <-----+
                          |
                   Local admin socket
                          |
                    Kernox daemon
                   /             \
       libbpf attaches            Local read-only status socket
        verified probes                  |
              |                      CLI and GTK
       Linux kernel hooks
              |
       Events via ring buffer -----> Kernox daemon -----> Alert history
```

1. A bundle contains an eBPF object and a signed manifest. The manifest binds
   the rule ID, version, mode, event ABI, object digest, and any supplied
   descriptions.
2. The daemon verifies the OpenPGP signature against the installed keyring and
   compares the object's SHA-256 digest before attaching it. A failed batch
   leaves previously active rules in place. Accepted packages are saved so
   the service can restore them on startup.
3. Probes send matching events through a ring buffer. The daemon retains the
   latest 16 alerts in `/var/lib/kernox/alerts.v2` and keeps routine telemetry
   in memory. Alert details can include event time, rule evidence, and
   kernel-captured process context when the rule supplies it.
4. The administrator controls rules through a private Unix socket. The CLI
   and GTK dashboard can read status through a separate local Unix socket.
   The dashboard runs as a regular user. Kernox opens no network listener.

On GNOME Shell 51, the optional Kernox panel icon can open or quit the
dashboard, hide the icon, show the enabled-rule count, and notify you about
new alerts. If GNOME has yet to discover the extension after installation,
sign out, sign back in, and enable **Kernox Panel** in Extensions.

## Trust and coverage

Kernox monitors one host. Live coverage depends on the running kernel's BTF,
available hooks, required modules or kernel features, and verified bundles
loaded on that host. The default service is alert-only. Enforcement packages
use a separate, explicitly authorized path.

Kernox is designed for one person administering their own Linux host. The
owner can inspect a signed bundle, apply it locally, and see what the running
daemon actually loaded. The dashboard and alerts stay on that machine.

The catalog records the test status and limits of the shipped rules. The
upgraded daemon rejects retired review bundles, and the installer skips them
when it restores approved rules.

A signature authenticates the bundle and its metadata. Maintainers review
the eBPF code and keep the private signing key on the signing machine. An
alert records the condition that matched. Confirming exploitation requires
additional evidence.

See the [detection catalog](detections/README.md) for coverage and known gaps,
and the [packaging guide](packaging/README.md) for maintainer builds.

## Test and contribute

```sh
./build.sh test
```

To check all 12 rules from a unified release, use the
[Fedora VM acceptance test](tests/release-vm.md).
See [CONTRIBUTING.md](CONTRIBUTING.md) for what to include with a change.
