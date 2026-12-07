#!/usr/bin/env bash
set -euo pipefail

with_azops=false
if [[ $# -eq 1 && $1 == --with-azops ]]; then
  with_azops=true
elif [[ $# -ne 0 ]]; then
  printf 'Usage: %s [--with-azops]\n' "$0" >&2
  exit 2
fi

cd -- "$(dirname -- "$0")/.."
commit=$(git rev-parse HEAD)
short_sha=$(git rev-parse --short "$commit")
archive="azure-sre-skills-$short_sha.tar.gz"
azops_out=.github/plugins/azure-sre/tools/azops/out

if $with_azops && [[ ! -d "$azops_out" ]]; then
  printf 'Missing %s. Run bash %s/build.sh first.\n' "$azops_out" "${azops_out%/out}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  checksum=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  checksum=(shasum -a 256)
else
  printf 'Install sha256sum or shasum to write the archive checksum.\n' >&2
  exit 1
fi

mkdir -p dist
workdir=$(mktemp -d dist/.package-offline.XXXXXX)
trap 'rm -rf -- "$workdir"' EXIT

if $with_azops; then
  mkdir "$workdir/tree"
  git archive --format=tar "$commit" | tar -xf - -C "$workdir/tree"
  cp -RP "$azops_out" "$workdir/tree/$azops_out"
  COPYFILE_DISABLE=1 tar -czf "$workdir/$archive" -C "$workdir/tree" .
else
  git archive --format=tar.gz -o "$workdir/$archive" "$commit"
fi

(cd "$workdir" && "${checksum[@]}" "$archive") > "$workdir/$archive.sha256"
mv "$workdir/$archive" "$workdir/$archive.sha256" dist/
printf 'Archive: dist/%s\nSHA-256: dist/%s.sha256\n' "$archive" "$archive"
