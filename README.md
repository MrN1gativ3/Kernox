<p align="center">
  <img src="./assets/kernox.png" alt="Kernox" width="100%">
</p>

<p align="center">
  <strong>eBPF-based Linux kernel security monitoring</strong>
</p>

---

## Overview

Kernox is a lightweight, eBPF-based Linux security monitoring tool designed to load signed detection packages and monitor suspicious kernel-level activity in real time.

It provides a signed detection loader, command-line diagnostics, and a native GTK console for reviewing alerts and coverage.

Kernox currently operates in alert-only mode.

## Features

- **eBPF-based monitoring** — Observe kernel-level activity in real time.
- **Modular detections** — Load supported detection packages without restarting the daemon.
- **Signed detection packages** — OpenPGP signature verification and SHA-256 integrity validation.
- **Behavioral detection** — Correlate kernel events to identify suspicious activity.
- **Native GTK alert console** — Review recent alerts, the evidence behind them, and coverage gaps.
- **Vulnerability exposure assessment** — Inspect kernel inventory against supported advisory data.
- **File integrity verification** — Verify files against trusted SHA-256 digests.
- **Local communication** — Separate control and monitoring interfaces using Unix domain sockets.

## Architecture

```text
              Signed Detection Packages
                         |
               Signature Verification
                         |
                  Kernox Daemon
                         |
                 eBPF Sensor Layer
                         |
                   Linux Kernel
                         |
                 Ring Buffer Events
                         |
               Telemetry & Correlation
                         |
               +---------+---------+
               |                   |
              CLI            GTK Dashboard
```

## Supported Detections

| Vulnerability | Detection Coverage |
|---------------|--------------------|
| CVE-2026-145930 (Dirty Wrap) | kTLS configuration attempts and subsequent privilege changes |

### Dirty Wrap — CVE-2026-145930

The initial detection package monitors kernel TLS activity and credential transitions.

Two monitoring modes are available:

- **Telemetry** — Monitors kTLS configuration attempts.
- **Privilege** — Correlates kTLS activity with subsequent transitions from a non-root effective UID to root.

Privilege correlation operates within a 30-second window for the same process.

These behavioral signals do not independently confirm successful exploitation of the vulnerability.

**References:**

- [Ubuntu Security Advisory](https://ubuntu.com/security/CVE-2026-145930)
- [Red Hat Security Advisory](https://access.redhat.com/security/cve/cve-2026-145930)

## Build and Installation

### Fedora

Install the required dependencies:

```bash
sudo dnf install gcc make clang libbpf-devel \
    openssl-devel pkgconf-pkg-config kernel-headers \
    glibc-devel glib2-devel gnupg2 diffutils python3 gtk4-devel
```

Build Kernox:

```bash
make
make dashboard
```

Run the test suite:

```bash
make test
```

### Requirements

- Linux kernel with BTF and supported eBPF hooks
- libbpf
- OpenSSL
- GnuPG (`gpgv`)
- GTK4 or GTK3 (optional, for the dashboard)
- BPF loading and attachment privileges

The CLI and daemon can be built without GTK.

## Detection Packages

Kernox uses signed detection packages to ensure that only authenticated and integrity-verified eBPF objects are loaded.

Each detection package contains three files:

```text
dirty-wrap-v1/
├── sensor.bpf.o
├── manifest
└── manifest.sig
```

The manifest defines the sensor ABI, detection ID, version, monitoring mode, and SHA-256 digest of the compiled eBPF object.

### Create and sign an alert package

Run `make package-alert` on the build machine. It writes a fresh
`build/packages/dirty-wrap-v1` directory containing the ELF and manifest.
Use the same compiler and kernel headers to reproduce the build. To opt in to
credential correlation, set `mode=privilege` in the manifest before signing.

On the signing machine, confirm `MAINTAINER_FINGERPRINT` is the approved alert
signer's fingerprint. Export only the public key and keep the export local.

```sh
alert=build/packages/dirty-wrap-v1
gpg --local-user "$MAINTAINER_FINGERPRINT" --detach-sign \
    --output "$alert/manifest.sig" "$alert/manifest"
gpg --export "$MAINTAINER_FINGERPRINT" > /path/to/local/maintainers.gpg
./build/kernox verify-package /path/to/local/maintainers.gpg "$alert"
```

The [scoped enforcement candidate](detections/CVE-2026-145930/enforcement/README.md)
uses a separate ABI, manifest mode, and enforcement signer trust store. Its
source is available for review. The daemon and dashboard remain alert-only.

Only reviewed detection packages should be signed. Keep the maintainer's private key on the signing machine.

## Usage

### Start the Daemon

Verify the maintainer's public-key fingerprint through a trusted channel before installing the keyring.

```bash
sudo install -d -m 0755 /run/kernox /etc/kernox
sudo install -d -m 0700 /run/kernox/control
sudo install -d -m 0750 -g "$(id -gn)" /run/kernox/dashboard
sudo install -m 0600 maintainers.gpg /etc/kernox/maintainers.gpg

sudo ./build/kernox daemon \
    /run/kernox/control \
    /etc/kernox/maintainers.gpg \
    /run/kernox/dashboard
```

### Load a Detection

```bash
sudo ./build/kernox load \
    /run/kernox/control \
    ./dirty-wrap-v1
```

Detection packages are verified before loading. Failed batch loads are rolled back without affecting previously active detections.

### Launch the Dashboard

```bash
./build/kernox-dashboard /run/kernox/dashboard
```

To add **Kernox** to your desktop's application grid, run `make install-desktop`
as your normal user. It installs the binaries under `~/.local/bin` and the
launcher and icon under your user data directory. The launcher connects to
`/run/kernox/dashboard`. Pass a different directory when launching from a
terminal. In a normal desktop session, launching Kernox again focuses the
open dashboard.

To update an existing launcher installation, close the running Kernox window,
then run `make install-desktop` from the workspace and reopen Kernox. This
replaces both user-level binaries in `~/.local/bin`. If the daemon predates
the Rules status operation, its administrator must restart it with the new
binary and reload verified packages. The desktop install does not restart it.

For a top-panel icon on **GNOME Shell 51**, install and enable the optional
extension as your normal user:

```sh
make panel
gnome-extensions install ./build/kernox-panel@local.kernox.shell-extension.zip
gnome-extensions enable kernox-panel@local.kernox
```

If GNOME on Wayland has yet to discover the installed extension, sign out
and back in before enabling it. Click the panel mark to open or focus Kernox.
The icon is a launcher. Connection and coverage status are shown in the
dashboard. Disable it with `gnome-extensions disable kernox-panel@local.kernox`.

The GTK console runs without root privileges and refreshes every two seconds over the daemon's read-only Unix socket. Alerts opens in a compact layout. Select an alert to open its scrollable details, then use **Back to alerts** to return to the list. Details include source and version, triggering PID and TID, effective UID transition, prior kTLS timing, kernel monotonic timestamp, and local wall-clock receipt time. The most recent 16 alerts are retained in memory. Ordinary kTLS events and the detection inventory are available through the CLI below.

**Rules** lists the verified bundles retained by the running daemon, including disabled rules. To change a rule, use the daemon owner's authenticated control socket. For a root-owned daemon using the example paths:

```sh
sudo ./build/kernox rule /run/kernox/control disable CVE-2026-145930
sudo ./build/kernox rule /run/kernox/control enable CVE-2026-145930
./build/kernox rules /run/kernox/dashboard
```

Disabling detaches that rule's probes and discards any undrained records. Previously received alerts stay visible. Re-enabling attaches the verified bytes retained in memory and starts with empty kernel correlation state. A failed reattach leaves the rule disabled. Rules and enabled states belong to the running daemon and are cleared on restart. The GTK app displays the confirmed state and leaves changes to the admin CLI.

**Pause** freezes the displayed snapshot. **Refresh now** requests one snapshot, including while paused. **Resume** returns to automatic refresh. The status line shows the connection, snapshot freshness, and coverage. Blocking is disabled.

The signed sensor ABI carries no executable, command line, parent, or child details. Kernox leaves those fields unavailable because looking up a PID after receipt can identify a different process. The alert view includes reviewed Dirty Wrap advisory context for the matching source. A privilege transition after kTLS activity can be legitimate, and exploitation attribution remains unverified.

Rebuild and restart the daemon before using this version of the console. Older daemons lack the alerts-only snapshot operation.

### View Status

```bash
./build/kernox dashboard /run/kernox/dashboard
```

### View Events

```bash
./build/kernox events /run/kernox/dashboard
```

## Additional Capabilities

### Vulnerability Exposure Assessment

Inspect the running kernel and retrieve supported vulnerability advisory information:

```bash
./build/kernox exposure CVE-2026-145930
```

Exposure assessment is independent of runtime detection. Verify the running kernel package against current vendor advisories to determine its patch status.

### File Integrity Verification

Compare a file against a trusted SHA-256 digest:

```bash
./build/kernox integrity \
    --sha256 "$trusted_digest" \
    /path/to/protected-file
```

A digest mismatch generates a generic integrity alert.

## Security Model

- Detection packages require a trusted OpenPGP signature.
- Compiled eBPF objects undergo integrity verification before loading.
- Control and monitoring interfaces use separate Unix domain sockets.
- Dashboard access does not require root privileges.
- No network-facing service is exposed.
- Unsigned detection packages are not supported.

Signatures establish package authenticity and integrity, not the safety of signed eBPF code. Maintainers must review detection artifacts before signing them.

## Current Limitations

- Single-host monitoring.
- Alert-only operation without active blocking.
- Runtime events and alerts are retained in memory.
- Detection packages must use a supported sensor ABI.
- CVE-specific exploitation attribution remains unverified.
- Exposure assessment does not independently establish kernel patch status.

## Contributing

Contributions are welcome in the following areas:

- Linux kernel vulnerability research
- eBPF-based detection development
- Behavioral detection and event correlation
- Detection validation and testing
- Dashboard improvements

All detection contributions should include documented detection logic, known limitations, and validation results.

Run `make test` before submitting changes.

---

<p align="center">
  <strong>K E R N O X</strong>
  <br>
  Runtime protection. Beyond patching.
</p>
