# Kernox

Kernox is an alert-only eBPF daemon for one Linux host. It verifies signed
detection packages before it loads them. The native GTK dashboard shows active
sensors, recent alerts, and coverage gaps over a local Unix socket. Blocking is
disabled. Dirty Wrap (CVE-2026-145930) is the first supported sensor ABI. Its
kTLS and credential observations support generic telemetry and alerts.
Reliable CVE-specific runtime attribution remains **unverified**.

## Build on Fedora

```sh
sudo dnf install gcc make clang libbpf-devel openssl-devel pkgconf-pkg-config kernel-headers glibc-devel gnupg2 diffutils python3 gtk4-devel
make
make dashboard
make test
```

The status CLI and daemon build without GTK. `make dashboard` prefers GTK4
and also supports GTK3 with `gtk3-devel`. Running the daemon requires
`/usr/bin/gpgv`, the libbpf and libcrypto shared libraries, kernel BTF, tracefs,
and BPF loading and attachment privileges. Only the named credential hook is
needed for privilege mode. The GUI never needs root.

## Sign a reviewed detection

On the signing machine, use an explicitly selected maintainer fingerprint.
Keep the private key on that machine. Review the detection source and the
artifact produced from it before signing. Copy only the signed package and
the maintainer's exported **public** key to the sensor host.

```sh
mkdir dirty-wrap-v1
cp build/ktls.bpf.o dirty-wrap-v1/sensor.bpf.o
digest=$(sha256sum dirty-wrap-v1/sensor.bpf.o)
printf 'kernox-ktls-v1\nid=CVE-2026-145930\nversion=1\nmode=telemetry\nsha256=%s\n' "${digest%% *}" > dirty-wrap-v1/manifest
gpg --local-user "$MAINTAINER_FINGERPRINT" --detach-sign \
  --output dirty-wrap-v1/manifest.sig dirty-wrap-v1/manifest
gpg --export "$MAINTAINER_FINGERPRINT" > maintainers.gpg
```

Set `mode=privilege` **before signing** to request the additional
credential probe. The package is exactly three named files. The manifest
binds the ABI, ID, positive integer version, mode, and SHA-256 of the ELF bytes.
A trusted signature authorizes reviewed kernel code. A signature and the
supported hook checks alone cannot establish that a BPF program is
observational. Only approve maintainers who review the compiled detector and
sign alert-only code. The bundled detector observes events and has no
enforcement hook. [GnuPG signature-verification documentation](https://www.gnupg.org/documentation/manuals/gnupg/gpgv.html)

## Run the daemon and dashboard

On the sensor host, verify the exported public-key fingerprints through your
trusted channel before installing the keyring. Pick a local group whose
members may view process IDs and alerts. The example uses your primary group.

```sh
sudo install -d -m 0755 /run/kernox /etc/kernox
sudo install -d -m 0700 /run/kernox/control
sudo install -d -m 0750 -g "$(id -gn)" /run/kernox/dashboard
sudo install -m 0600 maintainers.gpg /etc/kernox/maintainers.gpg
sudo ./build/kernox daemon /run/kernox/control /etc/kernox/maintainers.gpg /run/kernox/dashboard
```

From another terminal, submit one package or a batch while the daemon stays
running. Then start the dashboard **as your normal user**.

```sh
sudo ./build/kernox load /run/kernox/control ./dirty-wrap-v1
./build/kernox-dashboard /run/kernox/dashboard
```

The GTK dashboard refreshes its snapshot every two seconds. To check the
read-only service without opening a window:

```sh
./build/kernox dashboard /run/kernox/dashboard
./build/kernox events /run/kernox/dashboard
```

The control socket accepts only the daemon UID. The separate status socket
uses the dashboard directory's group and accepts only read requests. Neither
socket is reachable over a network listener. Keep the parent directories
under trusted ownership to prevent socket-path replacement.

Kernox snapshots its explicit public keyring at startup and verifies each
detached signature with `gpgv`. It checks all package digests before loading
any package in the batch and loads from those same verified memory buffers.
It rejects a reused ID, even with a higher version, so the earlier instance
remains active. If any package fails to load or attach, staged attachments are
removed and the previously active detections stay in place. A client timeout
can leave the outcome unknown. Read the dashboard before retrying. There is no
unsigned monitor entry point.

The prototype accepts up to eight packages per request and 16 active
detections. It currently accepts only `kernox-ktls-v1` packages using the
reviewed setsockopt and optional commit_creds hooks, ring-buffer event layout,
and settings maps. Package size limits are 511 bytes for the manifest, 8 KiB
for the detached signature, and 128 KiB for the ELF. Active detections and
the latest 16 alerts are held in memory for the lifetime of the daemon.
`kernox events` returns the latest 32 accepted events as JSON lines.
Stop with Ctrl-C or SIGTERM. A forced kill can leave stale socket files.
Remove those files only after you confirm that the daemon has stopped.
`gpgv` treats exported keys in its keyring as trusted. Review expiry and
revocation when curating the keyring, and restart the daemon after key changes.

## Correlate privilege changes

Load a package signed with `mode=privilege` to request this rule. If either required
hook fails to load or attach, the batch is rejected and the dashboard reports
the gap. A separately signed `telemetry` package only needs the setsockopt hook.

The rule emits a generic `privilege_change_after_ktls` alert when a task enters `commit_creds` with a nonzero current effective UID and an incoming effective UID of zero, within 30 monotonic seconds of a captured kTLS configuration attempt in the same process. IDs are kernel-global, so ordinary root in a user namespace mapped to a nonzero host UID falls outside this rule. The correlation joins on TGID and group-leader start time to account for PID reuse. It uses a 4,096-entry LRU map. Entries can be evicted and history is lost on restart. The rule follows neither parent-child lineage nor threads across a change in group-leader identity. Read and update failures are counted and reported at shutdown.

A setup attempt can fail. Authorized credential changes can also satisfy the rule. The alert does not identify whether the transition was expected, and the monitor applies no allowlist or blocking. The alert provides the old and incoming effective UID, PID, TID, and time since observed kTLS setup. It does not attribute the transition to Dirty Wrap. [Linux credential documentation](https://github.com/torvalds/linux/blob/master/Documentation/security/credentials.rst)

## Assess exposure separately

The vendor advisories describe a local Linux kernel TLS flaw affecting the integrity of cached read-only file contents. Ubuntu rated it High and Red Hat rated it Important when checked on December 18, 2026. [Ubuntu advisory](https://ubuntu.com/security/CVE-2026-145930) · [Red Hat advisory](https://access.redhat.com/security/cve/cve-2026-145930)

1. Collect inventory with `./build/kernox exposure CVE-2026-145930` and `cat /etc/os-release` on the host. The default assessment is `unknown`. Kernox prints the running kernel release and advisory links.
2. Identify the package owning the booted image. On Ubuntu, use `dpkg-query -S "/boot/vmlinuz-$(uname -r)"`, then run `dpkg-query -W -f='${source:Package}\t${source:Version}\n' PACKAGE` with that binary package name. On Red Hat, use `rpm -qf "/boot/vmlinuz-$(uname -r)"`. A newly installed kernel can differ from the booted one.
3. For a confirmed official Ubuntu source, pass the release number and source package to the optional lookup. For example, if the booted package on Ubuntu 24.04 comes from Canonical's `linux` source, run `./build/kernox exposure CVE-2026-145930 --ubuntu-source 24.04 linux`. The dated result is in `ubuntu_source_assessment`, alongside the operator-supplied inputs. Host `assessment` stays `unknown` because Kernox does not verify those inputs against the running kernel.
4. The offline snapshot covers selected rows only. For example, Ubuntu 18.04 `linux` reports `not_affected`, while 18.04 `linux-hwe-5.4` reports `affected`. Unlisted pairs and the default Fedora run report `unknown`. For a current host decision, compare the exact booted package version and flavor against the live vendor advisory and linked errata. The snapshot does not compare versions or establish whether a particular build includes a fix. Use the actual kernel supplier's advisory for other distributions or custom kernels.

## Validate with ordinary loopback TLS

Install Fedora's `openssl` package for this check. In **terminal 1**, keep the
daemon running with a signed privilege-mode package loaded. Open GTK as your
normal user and confirm the sensor shows as active. In **terminal 2**, start
the test server as your normal user. This needs an OpenSSL build with
`-ktls` and a host that supports kTLS. The certificate and key are temporary.

```sh
(
  work=$(mktemp -d) || exit 1
  trap 'rm -rf -- "$work"' EXIT
  cd "$work" || exit 1
  openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj /CN=localhost \
    -keyout key.pem -out cert.pem &&
  openssl s_server -accept 127.0.0.1:4443 -cert cert.pem -key key.pem \
    -tls1_2 -ktls -www -naccept 1
)
```

Once the server prints `ACCEPT`, send an ordinary request from **terminal 3**.

```sh
printf 'GET / HTTP/1.0\r\n\r\n' |
  timeout 10s openssl s_client -connect 127.0.0.1:4443 -tls1_2 -ktls -quiet
```

Look for HTTP 200 in terminal 3 and `ktls_configuration_attempt` records in `kernox events`. For the OpenSSL PIDs, expect only telemetry. This is a live negative check for the correlation rule. If TLS succeeds with zero records, check attachment and whether OpenSSL attempted kTLS. OpenSSL can fall back to userspace TLS. [OpenSSL client documentation](https://docs.openssl.org/3.5/man1/openssl-s_client/)

## Check one file against a trusted digest

```sh
./build/kernox integrity --sha256 "$trusted_digest" /path/to/protected-file
```

Use a SHA-256 digest from a trusted package or a separately verified copy. The command reads one regular file without BPF privileges, rejects final-component symlinks and special files, and emits a generic integrity alert if the digest differs. Exit codes are 0 for a match, 3 for a mismatch, 1 for a check or output failure, and 2 for invalid arguments. The check can miss transient corruption between reads. A mismatch can have an ordinary cause and cannot attribute an incident to Dirty Wrap.

## Contribute

- `src/kernox.c` handles standalone CLI checks. `src/daemon.c` owns live state and local sockets, `src/package.c` authenticates packages, `src/sensor.c` loads verified ELF objects, and `src/dashboard.c` is the native GTK client. `detections/CVE-2026-145930/ktls.bpf.c` contains the probe, and its adjacent `ktls.h` contains the shared event layout, filter, and advisory references. Add new sources under `detections/<CVE>/`. An independently signed ID can be added live when its sensor uses the supported ABI. Extending the ABI requires a reviewed change to the daemon.
- Keep probe filters and output fields close to the hook. Describe exact event semantics, known gaps, and any privileged prerequisites. Keep vendor exposure evidence independent of observed runtime behavior.
- Run `make test` for the CLI, advisory lookup, integrity, and filter checks. The correlation predicate tests a matching transition, absent or stale kTLS history, and unrelated UID changes. The ring-buffer callback tests expect exactly four telemetry records for the synthetic loopback baseline and a generic alert for a synthetic positive. The daemon integration test uses temporary OpenPGP keys, Unix sockets, and a test-only BPF backend. It checks signature rejection, tamper rejection, batch rollback, and read-only status. These tests do not require BPF privileges. Use the benign workload above on the target host to check attachment and live telemetry. Record the kernel and libbpf versions with the results.
- For future AI-assisted authoring, review vendor advisories and relevant defensive source material, propose a local detection diff with synthetic tests and a benign validation plan, and document the signal's evidence and limitations. A human maintainer reviews the source, claims, and test results and personally decides what to publish.
