"""Check the retained CVE rule's synthetic telemetry and dashboard alert."""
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


if __name__ == "__main__":
    main()
