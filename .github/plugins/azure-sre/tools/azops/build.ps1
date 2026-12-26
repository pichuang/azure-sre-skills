<#
.SYNOPSIS
Test azops and publish a self-contained executable on macOS, Linux, or Windows.

.DESCRIPTION
Runs the unit tests, then dotnet publish. AzOps.csproj makes publish self-contained and ReadyToRun for
the SDK's RID, and rejects RIDs azops doesn't support. build.sh forwards here. Set DOTNET to use a
specific .NET 10 dotnet executable. Works in PowerShell 7 and Windows PowerShell 5.1.

.EXAMPLE
pwsh .github/plugins/azure-sre/tools/azops/build.ps1

.EXAMPLE
pwsh build.ps1 -Rid win-arm64 -Output ./dist/win-arm64 -SkipTests
#>
[CmdletBinding()]
param(
    [ValidateSet('', 'osx-arm64', 'osx-x64', 'linux-x64', 'linux-arm64', 'win-x64', 'win-arm64')]
    [string]$Rid = '',
    [string]$Output = '',
    [switch]$SkipTests
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$sdk = 'dotnet'
if ($env:DOTNET) { $sdk = $env:DOTNET }
function Invoke-Sdk {
    & $sdk @args
    if ($LASTEXITCODE -ne 0) { throw "dotnet $($args -join ' ') failed with exit code $LASTEXITCODE" }
}

# Resolve a relative -Output against the caller's directory, then work from the project directory.
if (-not $Output) { $Output = Join-Path $PSScriptRoot 'out' }
elseif (-not [System.IO.Path]::IsPathRooted($Output)) { $Output = Join-Path (Get-Location).Path $Output }

$version = (& $sdk --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or -not $version.StartsWith('10.')) {
    [Console]::Error.WriteLine("azops requires the .NET 10 SDK; $sdk reports $version")
    exit 2
}

# Use the runtime next to the selected SDK, not an unrelated global DOTNET_ROOT.
$runtime = & $sdk --list-runtimes | Where-Object { $_ -match '^Microsoft\.NETCore\.App 10\.' } | Select-Object -First 1
$root = $null
if ($runtime -match '\[(.+)[\\/]shared[\\/]Microsoft\.NETCore\.App\]$') { $root = $Matches[1] }
if (-not $root -or -not (Test-Path -LiteralPath (Join-Path $root 'shared'))) {
    [Console]::Error.WriteLine("Could not locate the .NET 10 runtime for $sdk")
    exit 2
}
$env:DOTNET_ROOT = $root

$project = Join-Path $PSScriptRoot 'AzOps.csproj'
if (-not $SkipTests) { Invoke-Sdk test (Join-Path $PSScriptRoot 'tests/AzOps.Tests.csproj') -c Release }
$publish = @('publish', $project, '-c', 'Release', '-o', $Output)
if ($Rid) { $publish += @('-r', $Rid) }
Invoke-Sdk @publish
