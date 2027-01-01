#!/usr/bin/python3
"""Test-only subprocess stand-in. Production executes the system GitHub CLI."""
import hashlib
import json
from pathlib import Path
import re
import sys

try:
    args = sys.argv[1:]
    assert args[:2] == ["attestation", "verify"] and "--deny-self-hosted-runners" in args
    def option(name):
        return args[args.index(name) + 1]

    assert option("--repo") == "MrN1gativ3/Kernox"
    assert json.loads(Path(option("--custom-trusted-root")).read_text()) == {"fixture": True}
    proof = json.loads(Path(option("--bundle")).read_text())
    assert re.fullmatch(option("--cert-identity-regex"), proof["identity"])
    assert proof["digest"] == hashlib.sha256(Path(args[2]).read_bytes()).hexdigest()
except (AssertionError, OSError, ValueError, KeyError, IndexError):
    sys.exit(1)
