<p align="center">
  <img src="./assets/kernox.png" alt="Kernox" width="100%">
</p>

<p align="center"><strong>Runtime protection. Beyond patching.</strong></p>

Kernox is a kernel runtime security and enforcement tool for a single Linux
host. Signed eBPF rules report kernel-level security events in a local GTK
dashboard and support workload-scoped protections while patches are pending.
Kernox targets Linux distributions that meet its runtime requirements. The
packaged installer uses systemd, and rule coverage depends on kernel features.

[Install](#install) · [Update rules](#update-rules) · [Upgrade Kernox](#upgrade-kernox) ·
[Check status](#check-status) · [Uninstall](#uninstall) · [Architecture](#architecture) ·
[v2 roadmap](#v2-roadmap) · [Build from source](#build-from-source) · [Package a release](#package-a-release)

## Install

**The application archive installs Kernox and its bundled rules in one step.**
Use the verification instructions for the release you download. Release
candidates are available as `kernox-release-assets` on the matching
[GitHub Actions run](https://github.com/MrN1gativ3/Kernox/actions/workflows/release.yml).

### Download and verify

Choose the application archive and checksum file for your CPU architecture.
Check the runtime requirements for your Linux distribution and kernel.
[GitHub Releases](https://github.com/MrN1gativ3/Kernox/releases) · [Runtime requirements](packaging/release-install.md)

- `kernox-VERSION-ARCH.tar.gz`
- `kernox-VERSION-ARCH-SHA256SUMS`
- `kernox-release.attestation.jsonl` for attested releases

From the download directory, use the checksum file's actual name.

```sh
sha256sum --check --ignore-missing kernox-VERSION-ARCH-SHA256SUMS
```

### Install the app and rules

Before running the installer as administrator, follow the
[release verification guide](packaging/release-install.md#verify-the-release).
Then extract the verified archive into a fresh directory and run the installer
from the extracted `Kernox` folder.

```sh
sudo ./manage.sh install
```

The installer verifies the bundled alert rules, starts Kernox, and loads them
automatically. Open **Kernox** from the app menu and check **Alert rules** for
**Enabled**.

On systems with APT or DNF, the installer installs missing runtime dependencies
from the configured repositories. If those repositories lack a library the
archive needs, use a compatible archive or build Kernox on the target system.

### Enable optional prevention

If you installed a unified release, the bundled prevention profiles are
approved with blocking off. Review the workload scope in **Prevention rules**
before enabling a profile. The system prompts for administrator authentication.
**Attached** confirms the hooks are active for the selected cgroup.
[Prevention scope guide](detections/scoped-prevention.md)

Each rule has a numeric ID above its title. Alerts show the same ID as the rule
that fired. Hover over the number to see the signed rule ID used by the CLI.
[Rule catalog](detections/rule_catalog.h)

## Update

### Update rules

For a rule-only update, download the separate `kernox-VERSION-ARCH-rules.tar.gz`
file and check it against the release's `-SHA256SUMS` file. Pass the archive
directly to the installed updater.

```sh
sudo kernox-manage update ~/Downloads/kernox-VERSION-ARCH-rules.tar.gz
```

Kernox verifies the attested catalog with its installed trust policy. New alert rules load
while the daemon is running. A higher signed version of an existing rule
briefly restarts the alert service. Kernox restores the previous rule set
if the new set fails to attach. Scoped prevention profiles follow their own
approval flow. [Prevention scope guide](detections/scoped-prevention.md)

### Upgrade Kernox

Download and verify the new **application archive**, then extract it into a
fresh directory. Run `sudo ./manage.sh install` from the new `Kernox` folder.
The installer reuses the installed trust and applies the bundled verified rules.

## Check status

```sh
kernox-manage status
sudo kernox-manage status --signatures
```

The first command shows running rules. The signature view checks installed
bundles and reports the prevention service state. Use
`kernox-manage status --events` for recent events.

After a reboot, start Kernox with
`sudo kernox-manage start`. For startup or attachment errors, see
`sudo journalctl -u kernox.service -n 50`. If the dashboard is disconnected,
check the service and your dashboard access. The installer grants dashboard
access to the invoking account’s primary group.

## Uninstall

Run `sudo kernox-manage uninstall` to remove the application and panel integration.
This keeps the installed trust settings, bundles, and saved alert history.

For a clean reinstall, run `sudo kernox-manage uninstall --purge`. This also deletes
the installed verification roots, approved alert bundles, prevention bundle,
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

![Kernox architecture flowchart showing signed-rule verification, the eBPF alert path, scoped prevention, and the passive network sensor](./assets/kernox-architecture.png)

1. A bundle contains an eBPF object and a manifest. The manifest binds
   the rule ID, version, mode, event ABI, object digest, and any supplied
   descriptions.
2. For attested releases, the daemon verifies the catalog against the
   approved GitHub release workflow, checks the manifest against the catalog,
   and compares the object's SHA-256 digest before attaching it. A failed batch
   leaves previously active rules in place. Accepted packages are saved for
   startup and verified again.
3. Probes send matching events through a ring buffer. The daemon retains the
   latest 16 alerts in `/var/lib/kernox/alerts.v2` and keeps routine telemetry
   in memory. Alert details can include event time, rule evidence, and
   kernel-captured process context when the rule supplies it.
4. The administrator controls rules through a private Unix socket. The CLI
   and GTK dashboard can read status through a separate local Unix socket.
   The dashboard runs as a regular user. Kernox opens no network listener.

The system installer enables **Kernox Panel** by default for the installing
user on GNOME Shell 51. Sign out and back in if GNOME has yet to discover the
extension. The icon opens or quits the dashboard, shows the enabled-rule count,
and notifies you about new alerts. **Hide Kernox panel** keeps it disabled
across reinstalls.

## Trust and coverage

Kernox monitors one host. Live coverage depends on the running kernel's BTF,
available hooks, required modules or kernel features, and verified bundles
loaded on that host. The default service is alert-only. Enforcement packages
use a separate, explicitly authorized path.

Kernox is designed for one person administering their own Linux host. The
owner can inspect a signed bundle, apply it locally, and see what the running
daemon actually loaded. The dashboard and alerts stay on that machine.

The daemon rejects retired review bundles, and the installer skips them
when restoring approved rules.

A release attestation binds the catalog to the approved build workflow.
Maintainers still review the eBPF code and validate supported workloads. An
alert records the condition that matched. Confirming exploitation requires
additional evidence.

See the [detection catalog](detections/README.md) for coverage and known gaps,
and the [packaging guide](packaging/README.md) for maintainer builds.

## v2 roadmap

### In progress

- **Keyless release verification.** GitHub Actions attests the application
  archive and rule catalog. The installer and updater verify those attestations
  without requiring users to import a maintainer key. The first attested release
  candidate installed successfully on a clean Linux VM.
- **Release validation.** Exercise newer rule versions and recovery from a
  failed attachment on more Linux distributions and kernel configurations.
- **Prevention coverage.** Live checks exercised L2CAP, libvirt read-only,
  TCP filters, and TUN/TAP. AF_ALG and PPPoE still need suitable kernels to verify
  expected denies, ordinary workload behavior, and rollback.
- **Passive network sensor.** The standalone sensor runs on one interface and
  prints JSON. Loopback TCP has been checked. Live UDP, IPv6, and IPv4
  header-option checks are pending.

### v2 targets

- **Practical network visibility.** Show per-interface counters and sensor
  status in the local dashboard. Keep collection payload-free and clearly
  distinguish network telemetry from security alerts.
- **Defensible rule coverage.** Add signed eBPF rules where kernel evidence can
  distinguish the behavior from ordinary use. Document the observed signal,
  supported kernels, and known gaps for every rule.
- **Clear rule and prevention status.** Show whether a bundle verified, whether
  its hooks attached, and which workload scope is protected. Give the operator
  an actionable reason when a rule fails to start and a clear path to roll back.

### Project goals

Keep Kernox usable by one person administering one Linux machine. Deliver the
application and signed rules together for first install, keep rule updates
independent, and make prevention an explicit choice for a defined workload.
Use the dashboard to explain what Kernox observed or blocked while vendor
patches are pending.

## Build from source

Install the [build requirements](packaging/README.md),
then build as a regular user.

```sh
./build.sh
```

To install a source build with publisher rules, use the matching attested rule
archive and obtain verification roots using the
[release verification guide](packaging/release-install.md#verify-the-release).

```sh
sudo ./manage.sh install --attestation-roots "$roots" --bundles /path/to/kernox-VERSION-ARCH-rules.tar.gz
```

## Create a detection

Place rule source under `detections/`. Use the
[signed eBPF alert rule guide](detections/ebpf-alerts.md) to define its stable ID,
observed evidence, and possible interpretation. When a rule changes, increment
its manifest version before signing.

## Package a release

Set the release version in [src/version.h](src/version.h) and tag the reviewed
commit. The release workflow builds and tests Kernox, attests the catalog,
and collects the application archive, rule update, and verification files.
[Maintainer packaging guide](packaging/README.md#package-a-release)

See [Contributing](CONTRIBUTING.md) for development guidelines.
