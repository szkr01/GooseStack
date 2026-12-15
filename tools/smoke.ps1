param(
    [string]$GhidraHome = $env:GHIDRA_INSTALL_DIR,
    [string]$Binary = "$env:SystemRoot/System32/where.exe"
)
$ErrorActionPreference = 'Stop'
if (!$GhidraHome) { throw 'Set GHIDRA_INSTALL_DIR or supply -GhidraHome' }
$ghidra = (Resolve-Path -LiteralPath $GhidraHome).Path
$inputFile = (Resolve-Path -LiteralPath $Binary).Path
$original = $env:GHIDRA_HEADLESS_JAVA_OPTIONS
Push-Location (Split-Path $PSScriptRoot)
try {
    & gradle "-PGHIDRA_INSTALL_DIR=$ghidra" buildExtension
    if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
    $archive = Get-ChildItem dist -Filter 'ghidra_12.1.4_PUBLIC_*_GooseStack.zip' |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (!$archive) { throw 'Expected Ghidra 12.1.4 extension archive' }
    $run = New-Item -ItemType Directory -Path "build/smoke-$([Guid]::NewGuid().ToString('N'))"
    $settings = Join-Path $run.FullName 'settings'
    $app = if ($settings.StartsWith("$env:USERPROFILE\", [StringComparison]::OrdinalIgnoreCase)) {
        'ghidra'
    } else { "$env:USERNAME-ghidra" }
    $extensions = Join-Path $settings "$app/ghidra_12.1.4_PUBLIC/Extensions"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($archive.FullName, $extensions)
    $env:GHIDRA_HEADLESS_JAVA_OPTIONS = "$original -Dapplication.settingsdir=`"$settings`""
    $log = Join-Path $run.FullName 'headless.log'
    & "$ghidra/support/analyzeHeadless.bat" $run.FullName check -import $inputFile `
        -scriptPath (Resolve-Path src/test/scripts).Path -preScript UseGooseStack.java `
        -postScript VerifyGooseStack.java -deleteProject *> $log
    if ($LASTEXITCODE -ne 0 -or !(Select-String -LiteralPath $log -Pattern 'PASS auto analysis' -Quiet) -or
            (Select-String -LiteralPath $log -Pattern 'Native batch failed' -Quiet)) {
        throw "Headless integration failed. See $log"
    }
    Select-String -LiteralPath $log -Pattern 'Enabled GooseStack|PASS auto analysis' |
        ForEach-Object { Write-Output $_.Line }
}
finally {
    $env:GHIDRA_HEADLESS_JAVA_OPTIONS = $original
    Pop-Location
}
