# Install the compiler locally. The extension only needs the resulting native executable.
$ErrorActionPreference = 'Stop'
$tools = Join-Path (Split-Path $PSScriptRoot) '.tools'
$release = 'goose-v2026.3-windows-x64'
$goose = Join-Path $tools "$release/goose.exe"
if (!(Test-Path -LiteralPath $goose)) {
    New-Item -ItemType Directory -Force $tools | Out-Null
    $zip = Join-Path $tools "$release.zip"
    curl.exe -fsSL --retry 2 "https://github.com/aardappel/goose/releases/download/v2026.3/$release.zip" -o $zip
    if ($LASTEXITCODE -ne 0) { throw 'Goose download failed' }
    # Use framework APIs on both Windows PowerShell 5.1 and PowerShell 7.
    $sha = [Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::OpenRead($zip)
    try { $digest = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
    finally { $stream.Dispose(); $sha.Dispose() }
    if ($digest -ne 'e30cfa398c0362cef4b8f311cf5496743920b6d3a6c4a6d818fc47ee1e56be7d') {
        throw 'Unexpected Goose compiler SHA-256'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $tools)
    Remove-Item -LiteralPath $zip
}
& $goose toolchain
if ($LASTEXITCODE -ne 0) { throw 'Goose needs a native C toolchain with thread support' }
