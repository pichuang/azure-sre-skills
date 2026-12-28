#!/bin/sh
# Forward to build.ps1, which tests and publishes azops on every platform. Takes the same options:
#   build.sh [-Rid <rid>] [-Output <dir>] [-SkipTests]
# Kept for existing docs and scripts/package-offline.sh. Needs PowerShell 7 (pwsh).
set -eu
here="$(cd -- "$(dirname -- "$0")" && pwd)"
if command -v pwsh >/dev/null 2>&1; then
  exec pwsh -NoProfile -File "$here/build.ps1" "$@"
fi
cat >&2 <<EOF
build.sh runs build.ps1 with PowerShell 7 (pwsh), which isn't on PATH. Install PowerShell 7, or run:
  dotnet test "$here/tests/AzOps.Tests.csproj" -c Release
  dotnet publish "$here/AzOps.csproj" -c Release -o "$here/out"
EOF
exit 2
