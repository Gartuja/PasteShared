$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root
try {
    Write-Host "Compilando PasteShared (Release) para Windows..."
    cargo build --release
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $DistDir = Join-Path $Root "dist"
    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
    Remove-Item (Join-Path $DistDir "vaultlink.exe") -ErrorAction SilentlyContinue
    Copy-Item (Join-Path $Root "target\release\pasteshared.exe") (Join-Path $DistDir "pasteshared.exe") -Force
    Write-Host "Binário gerado em: $(Join-Path $DistDir 'pasteshared.exe')"
} finally {
    Pop-Location
}
