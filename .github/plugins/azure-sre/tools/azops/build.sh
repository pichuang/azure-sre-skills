#!/bin/bash
set -euo pipefail

cd -- "$(dirname -- "$0")"
sdk="${DOTNET:-dotnet}"
version=$("$sdk" --version)
if [[ "$version" != 10.* ]]; then
  printf 'azops requires the .NET 10 SDK; %s reports %s\n' "$sdk" "$version" >&2
  exit 2
fi

# Use the runtime next to the selected build, not an unrelated global DOTNET_ROOT.
export DOTNET_ROOT
DOTNET_ROOT="$("$sdk" --list-runtimes | awk '/^Microsoft.NETCore.App 10\./ && !found { p=$0; sub(/^[^[]*\[/, "", p); sub(/\/shared\/Microsoft.NETCore.App\]$/, "", p); print p; found=1 }')"
if [[ ! -d "$DOTNET_ROOT/shared/Microsoft.NETCore.App" ]]; then
  printf 'Could not locate the .NET 10 runtime for %s\n' "$sdk" >&2
  exit 2
fi

case "$(uname -s):$(uname -m)" in
  Darwin:arm64) rid=osx-arm64 ;;
  Darwin:x86_64) rid=osx-x64 ;;
  Linux:aarch64) rid=linux-arm64 ;;
  Linux:x86_64) rid=linux-x64 ;;
  *) printf 'Unsupported build platform\n' >&2; exit 2 ;;
esac

"$sdk" restore tests/AzOps.Tests.csproj
"$sdk" restore AzOps.csproj -r "$rid" -p:SelfContained=true -p:PublishReadyToRun=true
"$sdk" build tests/AzOps.Tests.csproj -c Release --no-restore
"$sdk" test tests/AzOps.Tests.csproj -c Release --no-build --no-restore
"$sdk" publish AzOps.csproj -c Release -r "$rid" --self-contained \
  -p:PublishReadyToRun=true --no-restore -o out
