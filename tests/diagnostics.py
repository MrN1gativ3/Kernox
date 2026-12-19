"""Synthetic diagnostic evidence. The reserved test ID has no coverage claim."""
import io
import json
import runpy
import sys
from pathlib import Path

module = runpy.run_path("tools/kernox-diagnostics")
parse_rule, scan, load_rules = (module[name] for name in ("parse_rule", "scan", "load_rules"))
RULE = {
    "schema": "kernox-journal-v1", "cve": "CVE-2099-0000",
    "advisory": "https://example.invalid/test", "unit": "fixture.service",
    "exe": "/usr/bin/fixture", "uid": "1000", "message_id": "a" * 32,
    "message": "Synthetic diagnostic marker",
}
ENTRY = {
    "_TRANSPORT": "journal", "_SYSTEMD_UNIT": RULE["unit"], "_EXE": RULE["exe"],
    "_UID": RULE["uid"], "MESSAGE_ID": RULE["message_id"], "MESSAGE": RULE["message"],
    "__REALTIME_TIMESTAMP": "123456",
}
if len(sys.argv) == 2:
    Path(sys.argv[1]).write_text(json.dumps(RULE))
    sys.exit()
if len(sys.argv) == 4:
    rule_path, keyring, untrusted = map(Path, sys.argv[1:])
    rules = load_rules(keyring, [rule_path])
    assert rules == [RULE]
    from subprocess import CalledProcessError
    for keys in (untrusted, keyring):
        if keys == keyring:
            (rule_path / "rule.json").write_text(json.dumps(RULE) + "\n")
        try:
            load_rules(keys, [rule_path])
        except CalledProcessError:
            pass
        else:
            raise AssertionError("Accepted unknown signer or modified rule")
else:
    rules = [parse_rule(json.dumps(RULE))]
    cases = [
        dict(ENTRY, MESSAGE=RULE["message"] + " look-alike"),
        dict(ENTRY, _UID="0"), dict(ENTRY, _EXE="/usr/bin/logger"),
        dict(ENTRY, _SYSTEMD_UNIT="other.service"), dict(ENTRY, _TRANSPORT="syslog"),
        dict(ENTRY, MESSAGE_ID="b" * 32), dict(ENTRY, MESSAGE=[RULE["message"]]),
        dict(ENTRY, __REALTIME_TIMESTAMP=None), ENTRY,
    ]
    from contextlib import redirect_stderr, redirect_stdout
    payload = b"x" * 65537 + b"\n" + b'{"MESSAGE":"one","MESSAGE":"two"}\n'
    payload += b"".join(json.dumps(case).encode() + b"\n" for case in cases)
    output = io.StringIO()
    with redirect_stdout(output), redirect_stderr(io.StringIO()):
        scan(io.BytesIO(payload), rules)
    assert [json.loads(line) for line in output.getvalue().splitlines()] == [{
        "event": "vendor_diagnostic_match", "cve": RULE["cve"], "unit": RULE["unit"],
        "advisory": RULE["advisory"], "journal_realtime_us": 123456,
    }]
