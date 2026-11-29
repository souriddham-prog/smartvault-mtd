param(
    [string]$Version = "v2.1.0"
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RootDir "out"
$DistDir = Join-Path $RootDir "dist"
$JarPath = Join-Path $DistDir "SmartVault-$Version.jar"
$SourceDir = Join-Path $RootDir "v2-core\src\com\smartvault\v2"

if (Test-Path $OutDir) {
    Remove-Item -Recurse -Force $OutDir
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

$JavaFiles = Get-ChildItem -Path $SourceDir -Filter "*.java" | ForEach-Object { $_.FullName }
if (-not $JavaFiles) {
    throw "No Java source files found in $SourceDir"
}

& javac --release 17 -d $OutDir @JavaFiles
if ($LASTEXITCODE -ne 0) {
    throw "javac failed with exit code $LASTEXITCODE"
}

& jar cfe $JarPath com.smartvault.v2.SmartVaultV21Window -C $OutDir .
if ($LASTEXITCODE -ne 0) {
    throw "jar failed with exit code $LASTEXITCODE"
}

Write-Host "Built $JarPath"
