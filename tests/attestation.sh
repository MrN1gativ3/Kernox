#!/bin/sh
set -eu
work=$(mktemp -d)
daemon=
trap 'if [ -n "$daemon" ]; then kill "$daemon" 2>/dev/null || :; wait "$daemon" 2>/dev/null || :; fi; rm -rf -- "$work"' EXIT
printf '{"fixture":true}\n' > "$work/roots.jsonl"
bundle="$work/bundle"
sh tools/prepare-package.sh build/alert-fixture.bpf.o "$bundle" kernox-alert-v1 fixture-attestation 1 alert
{
    printf 'kernox-bundle-v1\n'
    sha256sum "$bundle/manifest" | cut -d ' ' -f 1
} > "$bundle/catalog"
python3 -B - "$bundle" <<'PY'
import hashlib
import json
from pathlib import Path
import sys
p = Path(sys.argv[1])
(p / "attestation.jsonl").write_text(json.dumps({
    "identity": "https://github.com/MrN1gativ3/Kernox/.github/workflows/release.yml@refs/tags/v0.1.0",
    "digest": hashlib.sha256((p / "catalog").read_bytes()).hexdigest(),
}) + "\n")
PY
cli=build/kernox-attested-test
"$cli" verify-package "$work/roots.jsonl" "$bundle"
tools/kernox-sync --check --kernox "$cli" --trust "$work/roots.jsonl" "$bundle"
mkdir -m 0700 "$work/control" "$work/status"
"$cli" daemon "$work/control" "$work/roots.jsonl" "$work/status" > "$work/daemon.log" 2>&1 &
daemon=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if [ -S "$work/control/control.sock" ]; then break; fi
    sleep 0.1
done
test -S "$work/control/control.sock" || { cat "$work/daemon.log" >&2; exit 1; }
"$cli" load "$work/control" "$bundle" | grep -Fq 'Loaded 1 detection(s)'

python3 -B - "$work" <<'PY'
from pathlib import Path
import runpy
import shutil
import sys

work = Path(sys.argv[1])
tree = work / "checkout"
source = work / "approved"
source.mkdir()
shutil.copytree(work / "bundle", source / "1")
release = runpy.run_path("tools/kernox-release")
for name in (*release["FILES"], "packaging/release-install.md"):
    copy_from = "build/kernox-attested-test" if name in ("build/kernox", "build/kernox-dashboard") else name
    target = tree / name
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(copy_from, target)
create_release = release["create_release"]
create_release.__globals__["ROOT"] = tree
create_release(work / "roots.jsonl", source, work / "app.tar.gz", attested=True)
PY
tar -xzf "$work/app.tar.gz" -C "$work"
test -f "$work/Kernox/packaging/release-keyless"
test ! -e "$work/Kernox/packaging/release-maintainers.gpg"
mkdir "$work/install"
DESTDIR="$work/install" sh "$work/Kernox/manage.sh" install --attestation-roots "$work/roots.jsonl"
cmp -s "$work/roots.jsonl" "$work/install/etc/kernox/attestation-roots.jsonl"
test ! -e "$work/install/etc/kernox/maintainers.gpg"
if build/kernox verify-package "$work/roots.jsonl" "$bundle" > "$work/error" 2>&1; then exit 1; fi
grep -Fq 'signature verification failed' "$work/error"

cp "$bundle/attestation.jsonl" "$work/original-proof"
sed 's@refs/tags/v0.1.0@refs/heads/main@' "$work/original-proof" > "$bundle/attestation.jsonl"
if "$cli" verify-package "$work/roots.jsonl" "$bundle" > "$work/error" 2>&1; then exit 1; fi
grep -Fq 'signature verification failed' "$work/error"
cp "$work/original-proof" "$bundle/attestation.jsonl"
printf 'x' >> "$bundle/catalog"
if "$cli" verify-package "$work/roots.jsonl" "$bundle" > "$work/error" 2>&1; then exit 1; fi
grep -Fq 'signature verification failed' "$work/error"
truncate -s -1 "$bundle/catalog"
sed -i 's/fixture-attestation/fixture-changed/' "$bundle/manifest"
if "$cli" verify-package "$work/roots.jsonl" "$bundle" > "$work/error" 2>&1; then exit 1; fi
grep -Fq 'manifest is not listed' "$work/error"
printf '%s\n' 'PASS: attested package load, staged install, wrong workflow, tampering, and production rejection of test proofs.'
