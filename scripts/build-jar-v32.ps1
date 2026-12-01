param(
    [string]$Version = "v3.2.0"
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RootDir "out"
$DistDir = Join-Path $RootDir "dist"
$JarPath = Join-Path $DistDir "SmartVault-$Version.jar"
$V2SourceDir = Join-Path $RootDir "v2-core\src\com\smartvault\v2"
$V3SourceDir = Join-Path $RootDir "v3-core\src\com\smartvault\v3"

if (Test-Path $OutDir) {
    Remove-Item -Recurse -Force $OutDir
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

$JavaFiles = @()
$JavaFiles += Get-ChildItem -Path $V2SourceDir -Filter "*.java" | ForEach-Object { $_.FullName }
$JavaFiles += Get-ChildItem -Path $V3SourceDir -Filter "*.java" | ForEach-Object { $_.FullName }
if (-not $JavaFiles) {
    throw "No Java source files found in $V2SourceDir or $V3SourceDir"
}

& javac --release 17 -d $OutDir @JavaFiles
if ($LASTEXITCODE -ne 0) {
    throw "javac failed with exit code $LASTEXITCODE"
}

& jar cfe $JarPath com.smartvault.v3.SmartVaultV32Window -C $OutDir .
if ($LASTEXITCODE -ne 0) {
    throw "jar failed with exit code $LASTEXITCODE"
}

Write-Host "Built $JarPath"
