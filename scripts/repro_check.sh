#!/usr/bin/env bash
# Reproducible-build check. Builds the Python sdist and wheel and the npm launcher tarball
# twice, with SOURCE_DATE_EPOCH set to the commit time as the release does: once in this
# checkout and once from a fresh copy of it (another path, new file times). Compares the
# two byte for byte; exits 1 and names each file that differs. Set REPRO_KEEP to an empty
# or new folder to keep both builds there for inspection.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
SOURCE_DATE_EPOCH="$(git -C "$repo" log -1 --format=%ct)"
export SOURCE_DATE_EPOCH
if [ -n "${REPRO_KEEP:-}" ]; then
  work="$REPRO_KEEP"
  mkdir -p "$work"
  if [ -n "$(ls -A "$work")" ]; then
    echo "REPRO_KEEP=$work is not empty" >&2
    exit 2
  fi
else
  work="$(mktemp -d "${TMPDIR:-/tmp}/pluginspector-repro.XXXXXX")"
  trap 'rm -rf -- "$work"' EXIT
fi

# The copy: every tracked or new (not ignored) file under python/, shared/ and ts/, and the
# root .gitignore (the sdist carries it), with their modes but fresh modification times;
# ts/node_modules is shared, not copied.
git -C "$repo" ls-files -z --cached --others --exclude-standard -- .gitignore python shared ts \
  | python3 -c '
import shutil, sys
from pathlib import Path
src, dst = Path(sys.argv[1]), Path(sys.argv[2])
for rel in sys.stdin.buffer.read().decode().split("\0"):
    if rel and (src / rel).is_file():
        (dst / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src / rel, dst / rel)
' "$repo" "$work/copy"
ln -s "$repo/ts/node_modules" "$work/copy/ts/node_modules"

build() { # build <source root> <output dir>
  mkdir -p "$2"
  (cd "$1/python" && uv build --quiet --out-dir "$2")
  (cd "$1/ts/packages/npm-cli" && npm pack --silent --pack-destination "$2" > /dev/null)
}
build "$repo" "$work/a"
build "$work/copy" "$work/b"

count=0
status=0
for first in "$work"/a/*; do
  name="$(basename "$first")"
  count=$((count + 1))
  if ! cmp -s "$first" "$work/b/$name"; then
    echo "differs: $name"
    status=1
  fi
done

if [ "$count" -ne 3 ]; then
  echo "expected 3 artifacts (sdist, wheel, npm tarball), found $count" >&2
  exit 1
fi
if [ "$status" -eq 0 ]; then
  echo "reproducible: $count artifacts identical"
fi
exit "$status"
