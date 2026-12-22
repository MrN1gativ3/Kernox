<p align="center">
  <img src="./assets/kernox.png" alt="Kernox" width="100%">
</p>

<p align="center"><strong>Runtime protection. Beyond patching.</strong></p>

Kernox is a Linux eBPF monitor with a local desktop dashboard. It
ships one signed detection rule and restores it on restart after approval.

[Install](#install) · [Build](#build-from-source) · [Create a detection](#create-a-detection) ·
[Package a release](#package-a-release) · [Update](#update) · [Uninstall](#uninstall) ·
[Architecture](#architecture) · [Contributing](CONTRIBUTING.md)

## Install

### Install from a release

1. Download the prebuilt Kernox archive for your architecture from the published candidate's **Assets** on [GitHub Releases](https://github.com/MrN1gativ3/Kernox/releases). Extract it. The archive contains the installer and signed alert bundles.
2. Obtain the maintainer's **public verification key** and confirm its full fingerprint through a trusted channel.
3. From the extracted directory, install and open Kernox.

```sh
sudo ./install.sh /path/to/verified-public.gpg
kernox-dashboard
```

Kernox starts the service and verifies and loads the adjacent `bundles/` directory. In **Rules**, look for an **Enabled** alert rule. The release installer keeps the service disabled at boot. The current release archive contains the alert bundle. Optional prevention uses the source workflow below.

### Build and install from a clone

Build as a regular user using the [Fedora build requirements](packaging/README.md#fedora-build-requirements). To use publisher-signed rules, check out the matching release tag and point the installer at `bundles/` from that extracted release.

```sh
./build.sh && sudo ./install.sh --bundles /path/to/extracted/Kernox/bundles /path/to/verified-public.gpg
kernox-dashboard
```

For locally signed rules in `bundle-output/signatures`, omit the `--bundles` argument. After the first install, you can also omit the public key path. Use the maintainer's signed bundles or sign your own on a trusted signing machine.

### Install both alerting and prevention

Use a source checkout built with `./build.sh --prevention`. Put the signed alert bundles in `bundle-output/signatures` and the signed prevention bundle in `bundle-output/prevention`. The installer finds both there.

```sh
sudo ./install.sh --with-prevention /path/to/verified-public.gpg
```

On an existing installation, omit the public key path. Kernox verifies both bundle types. Prevention uses its existing keyring if configured. Otherwise this explicit install authorizes the verified alert key for prevention as well.

In **Rules → Dirty Wrap · Prevention bundle**, select **Enable blocking**. **Attached** confirms the kernel hook is active. Blocking applies only to workloads in the configured scope. Use **Disable blocking** before replacing an active prevention bundle. [Scope and benign validation guide](detections/CVE-2026-145930/enforcement/prevention.md)

## Build from source

Install the [Fedora build requirements](packaging/README.md#fedora-build-requirements) once. Run `./build.sh` to compile the engine, dashboard, and sensors. Use `./build.sh --prevention` to include prevention support. Build products go to `build/`.

## Create a detection

Put the rule's source under `detections/` and use the [signed eBPF alert rule guide](detections/ebpf-alerts.md) to compile, package, and sign it with your authorized key. Give the detection a stable ID, describe what it observes, and test benign look-alikes before claiming CVE coverage.

For the built-in alert bundle, run `./bundle.sh --sign "$SIGNER_FINGERPRINT" "$PUBLIC_KEYRING"`. Add `--prevention` before `--sign` for the optional prevention bundle. Running `./bundle.sh` by itself prepares an unsigned bundle. Successful rebuilds archive the previous output under `bundle-archive/`.

## Package a release

The installer is the provided `install.sh` script. The [release packaging command](packaging/README.md#package-a-release) assembles it with the prebuilt application and verified alert bundles into one archive for release assets.

## Update

### Check and load signed rules

Use `update.sh` from the checkout or extracted release.

| Input | Command |
| --- | --- |
| Check a signed bundle without loading it | `sudo ./update.sh --check /path/to/signed-bundle` |
| The release's `bundles/` or the checkout's `bundle-output/signatures` | `sudo ./update.sh` |
| One extracted signed bundle | `sudo ./update.sh /path/to/signed-bundle` |
| A directory containing signed bundles | `sudo ./update.sh /path/to/signed-bundles` |

With `--check`, Kernox verifies signatures and object digests using the
installed keyring. It prints rule IDs, versions, and modes. This works with
the service stopped and does not verify kernel attachment.

To load rules, start the service. Kernox loads approved bundles without a service
restart, and saves them for future restarts. It skips identical copies and
rejects conflicting versions or digests for an existing rule ID. The approved
set supports up to 16 bundles.

### Update the application

From a fresh prebuilt release, run `sudo ./install.sh`. From source, rebuild
first with `./build.sh`, then run `sudo ./install.sh`. The installer reuses the
trusted keyring, restarts the service, and restores the approved rules.

## Check status

```sh
systemctl status kernox.service
kernox rules /run/kernox/dashboard
kernox events /run/kernox/dashboard
```

If the service is stopped after a reboot, start it with
`sudo systemctl start kernox.service`. For startup or attachment errors, see
`sudo journalctl -u kernox.service -n 50`. If the dashboard is disconnected,
check that the service is running and that your current session belongs to
the group selected at install. The installer uses the invoking account’s
primary group for dashboard access.

## Uninstall

Run `sudo ./uninstall.sh` to remove the application and panel integration.
This keeps the installed trust settings, bundles, and saved alert history.

For a clean reinstall, run `sudo ./uninstall.sh --purge`. This also deletes
the installed public keyrings, approved alert bundles, prevention bundle,
configuration, and alert history. Move workloads out of the prevention
cgroup before purging so it can be removed. Files in your source checkout
or downloads and entries in the system journal remain available.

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
- **Vendor diagnostics.** A separate tool matches signed rules against local
  journal records and reports findings on the CLI.
  [Vendor diagnostic guide](detections/vendor-diagnostics.md)

## Architecture

```text
Signed bundle                 Installed maintainer public keyring
      |                                      |
      +--------> update.sh / kernox-sync <----+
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

The catalog records the test status and limits of the shipped rule. The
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
make -j4 test dashboard-test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for what to include with a change.
