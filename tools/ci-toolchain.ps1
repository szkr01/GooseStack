# Install pinned build inputs in the GitHub runner's temporary directory.
$ErrorActionPreference = 'Stop'
if (-not $env:RUNNER_TEMP -or -not $env:GITHUB_ENV) {
    throw 'This script requires RUNNER_TEMP and GITHUB_ENV.'
}
$deps = Join-Path $env:RUNNER_TEMP 'goosestack-toolchain'
New-Item -ItemType Directory -Force $deps | Out-Null

function Download-Verified($Url, $Path, $Sha256) {
    curl --fail --silent --show-error --location --retry 3 --output $Path $Url
    if ($LASTEXITCODE -ne 0) { throw "Download failed: $Url" }
    if ((Get-FileHash -Algorithm SHA256 $Path).Hash -ne $Sha256) {
        throw "SHA-256 mismatch: $Url"
    }
}

$ghidra = 'ghidra_12.1.4_PUBLIC'
$zip = Join-Path $deps ($ghidra + '.zip')
$ghidraUrl = 'https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip'
Download-Verified $ghidraUrl $zip 'ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db'
if ($IsWindows) {
    Expand-Archive -LiteralPath $zip -DestinationPath $deps -Force
    & (Join-Path $PSScriptRoot 'bootstrap.ps1')
    $goose = Join-Path (Split-Path $PSScriptRoot) '.tools/goose-v2026.3-windows-x64/goose.exe'
}
else {
    unzip -qo $zip -d $deps
    if ($LASTEXITCODE -ne 0) { throw 'Ghidra extraction failed' }
    $archive = Join-Path $deps 'goose.tar.gz'
    $gooseUrl = 'https://github.com/aardappel/goose/releases/download/v2026.3/goose-v2026.3-linux-x64.tar.gz'
    Download-Verified $gooseUrl $archive '06ac30284338269d3996d457412bf4f2b47c1f9a5601de65b6317187fe78d5c9'
    tar -xzf $archive -C $deps
    if ($LASTEXITCODE -ne 0) { throw 'Goose extraction failed' }
    $goose = Join-Path $deps 'goose-v2026.3-linux-x64/goose'
}
if (-not (Test-Path -LiteralPath $goose -PathType Leaf)) { throw 'Missing Goose compiler' }
& $goose toolchain
if ($LASTEXITCODE -ne 0) { throw 'Missing native C toolchain' }
"GHIDRA_INSTALL_DIR=$(Join-Path $deps $ghidra)" >> $env:GITHUB_ENV
"GOOSE=$goose" >> $env:GITHUB_ENV
