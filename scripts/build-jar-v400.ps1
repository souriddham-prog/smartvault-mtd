$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RootDir "out\v4"
$DistDir = Join-Path $RootDir "dist"
$JarPath = Join-Path $DistDir "SmartVault-v4.0.0.jar"
$V2SourceDir = Join-Path $RootDir "v2-core\src\com\smartvault\v2"
$V3SourceDir = Join-Path $RootDir "v3-core\src\com\smartvault\v3"
$V4SourceDir = Join-Path $RootDir "v4-core\src\com\smartvault\v4"

if (Test-Path $OutDir) {
    Remove-Item -Recurse -Force $OutDir
}
New-Item -ItemType Directory -Force -Path $OutDir,$DistDir | Out-Null

$JavaFiles = @()
$JavaFiles += Get-ChildItem -Path $V2SourceDir -Filter "*.java" | ForEach-Object { $_.FullName }
$JavaFiles += Get-ChildItem -Path $V3SourceDir -Filter "*.java" | ForEach-Object { $_.FullName }
$JavaFiles += Get-ChildItem -Path $V4SourceDir -Filter "*.java" | ForEach-Object { $_.FullName }

& javac --release 25 -d $OutDir @JavaFiles
if ($LASTEXITCODE -ne 0) { throw "javac failed with exit code $LASTEXITCODE" }

& jar cfe $JarPath com.smartvault.v4.SmartVaultV400Window -C $OutDir .
if ($LASTEXITCODE -ne 0) { throw "jar failed with exit code $LASTEXITCODE" }

Write-Host "Built $JarPath"
