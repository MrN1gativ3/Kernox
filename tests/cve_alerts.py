"""Check the signed alert fixtures at the dashboard feed."""
import json
from pathlib import Path
import sys


def main():
    events = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
    snapshot = Path(sys.argv[2]).read_text().splitlines()
    assert snapshot[0].startswith("kernox-alerts-v1\t")
    telemetry, alert = events
    assert telemetry["event"] == "ktls_configuration_attempt"
    assert telemetry["classification"] == "telemetry"
    assert alert["event"] == "privilege_change_after_ktls"
    assert alert["classification"] == "alert"
    assert (alert["old_euid"], alert["new_euid"]) == (1000, 0)
    [row] = [line.split("\t") for line in snapshot if line.startswith("alert\t")]
    assert row[2:11] == ["CVE-2026-145930", "3", "200", row[5], "12", "12", "1000", "0", "100"]
    assert row[11:13] == [alert["description"], alert["potential"]]
    assert row[13:] == ["fixture-worker", "fixture-parent", "8", "3"]
    print("PASS CVE-2026-145930: one correlated alert reached the dashboard; ordinary kTLS produced telemetry only.")


def check_faults(snapshot, manifests):
    expected = {}
    for manifest in manifests:
        fields = dict(line.split("=", 1) for line in Path(manifest).read_text().splitlines()[1:])
        expected[fields["id"]] = fields
    rows = [line.split("\t") for line in Path(snapshot).read_text().splitlines()]
    faults = [row for row in rows if row[0] == "signed-alert"]
    assert expected and len(faults) == len(expected), "missing or duplicate fault fixture alerts"
    assert [row[2] for row in rows if row[0] == "alert"] == ["CVE-2026-145930"]
    for row in faults:
        fields = expected.pop(row[2])
        assert row[3] == fields["version"]
        assert row[9] == "1"
        assert row[10:12] == [fields["description"], fields["potential"]]
        print(f"PASS {row[2]}: synthetic fault alert reached the dashboard feed.")
    assert not expected


if __name__ == "__main__":
    if sys.argv[1] == "--faults":
        check_faults(sys.argv[2], sys.argv[3:])
    else:
        main()
