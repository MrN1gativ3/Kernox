#!/usr/bin/python3
"""Build and exercise Kernox sensors with synthetic evidence and test-only signatures."""
import argparse
import os
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cves", action="store_true", help="report pass or fail for each CVE candidate")
    parser.add_argument("--dashboard", action="store_true", help="open the isolated synthetic dashboard")
    args = parser.parse_args()
    if os.geteuid() == 0:
        print("Run synthetic tests as a regular user.", file=sys.stderr)
        return 2

    root = Path(__file__).resolve().parents[1]
    print("Synthetic sensor checks use disposable keys and a test daemon.", flush=True)
    print("They do not attach eBPF programs or exercise a vulnerability.", flush=True)
    try:
        if args.dashboard:
            targets = ["dashboard", "cve-test", "SHOW_CVE_DASHBOARD=1"]
        elif args.cves:
            targets = ["cve-test"]
        else:
            targets = ["dashboard", "test", "dashboard-test"]
        return subprocess.run(["make", *targets], cwd=root).returncode
    except OSError as error:
        print(f"Could not start the test suite: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
