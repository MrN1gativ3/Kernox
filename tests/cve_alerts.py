"""Assert that exactly the positive fixture for each candidate reaches both outputs."""
import json
from pathlib import Path
import sys

CANDIDATES = ("CVE-2026-99513", "CVE-2026-99362", "CVE-2026-143152")


def main():
    events, snapshot = (Path(path).read_text().splitlines() for path in sys.argv[1:])
    expected = {f"candidate-{cve}" for cve in CANDIDATES}
    records = [json.loads(line) for line in events]
    alerts = [line.split("\t") for line in snapshot if line.startswith("signed-alert\t")]

    if not snapshot or not snapshot[0].startswith("kernox-alerts-v1\t"):
        print("FAIL: dashboard snapshot unavailable", file=sys.stderr)
        return 1
    success = len(records) == len(alerts) == len(expected)
    for cve in CANDIDATES:
        source = f"candidate-{cve}"
        hits = [event for event in records if event.get("source") == source]
        rows = [row for row in alerts if row[2] == source]
        passed = (
            len(hits) == len(rows) == 1
            and hits[0].get("classification") == "alert"
            and hits[0].get("evidence") == 1
            and hits[0].get("monotonic_ns") == 406
            and hits[0].get("description") == rows[0][-2]
            and hits[0].get("potential") == rows[0][-1]
            and rows[0][-1].startswith("Potential kernel fault")
            and len(rows[0]) == 12
            and rows[0][3:10] == ["1", "406", rows[0][5], "12", "12", "1000", "1"]
        )
        if passed:
            print(f"PASS {cve} — one positive alert, five look-alikes ignored, dashboard snapshot matched")
        else:
            print(f"FAIL {cve} — expected one positive alert in events and dashboard snapshot", file=sys.stderr)
        success &= passed
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
