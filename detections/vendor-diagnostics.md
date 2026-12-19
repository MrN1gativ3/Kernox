# Vendor journal diagnostics

Kernox can read native records from the local systemd journal using separately
signed diagnostic rules. The matcher verifies all signatures before reading the
journal. It requires an exact message and message ID from the expected service
unit, executable, and UID. A text look-alike from a different process or
transport is ignored. The message ID and message are application fields.
Attribution depends on the signed rule's vendor evidence and the trustworthiness
of the emitting application and local journal.

Each rule directory contains `rule.json` and `rule.json.sig`. The JSON object
has these exact string fields:

| Field | Value |
| --- | --- |
| `schema` | `kernox-journal-v1` |
| `cve` | CVE ID linked to the diagnostic by vendor evidence |
| `advisory` | HTTPS URL of the evidence |
| `unit` | Exact systemd service unit |
| `exe` | Exact executable path |
| `uid` | Decimal UID as recorded by journald |
| `message_id` | Exact 32-character lowercase journal message ID |
| `message` | Exact single-line vendor diagnostic |

Before signing, verify a vendor-confirmed or independently confirmed positive
record and benign records that resemble it. A CVE mentioned in free text, a
routine error, or a package version is insufficient. Sign the exact reviewed JSON
on the maintainer's signing machine:

```sh
gpg --local-user "$MAINTAINER_FINGERPRINT" --detach-sign \
    --output "$bundle/rule.json.sig" "$bundle/rule.json"
```

Use an explicitly trusted public keyring. Run with an account already authorized
to read the relevant system journal. The following command reads the current boot.
Add `--follow` to watch only new records.

```sh
kernox-diagnostics --keyring /path/to/diagnostic-maintainers.gpg /path/to/verified-rule
```

The separate reader accepts up to 16 rule directories and emits JSON lines on
stdout with the CVE, service, advisory, and journal receipt timestamp. It omits
raw messages and does not load eBPF objects, write to the daemon, or populate the
GTK alert list. Local journal retention and the configured reader's access limit
visibility. The synthetic test record validates the matcher and contributes zero
CVEs to runtime coverage.
