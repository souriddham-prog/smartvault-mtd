$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RootDir "benchmarks\\output"
$OfflineSrc = Join-Path $RootDir "benchmarks\\cpp-attacker-sim\\offline_attacker_v400.cpp"
$MemSrc = Join-Path $RootDir "benchmarks\\cpp-attacker-sim\\mem_scrubber_probe_v400.cpp"
$OfflineExe = Join-Path $OutDir "offline_attacker_v400.exe"
$MemExe = Join-Path $OutDir "mem_scrubber_probe_v400.exe"
$ReportPath = Join-Path $OutDir "cpp_v400_eval_report.md"
$SingleFixture = Join-Path $RootDir "benchmarks\\fixtures\\v400_single_header.bin"
$DualFixture = Join-Path $RootDir "benchmarks\\fixtures\\v400_dual_header.bin"
foreach($fixture in @($SingleFixture,$DualFixture)){if(-not(Test-Path -LiteralPath $fixture -PathType Leaf)){throw "Required Java v4.0.0 header fixture missing: $fixture"}}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Compiler = $null
foreach ($name in @("g++", "clang++", "cl")) { $cmd=Get-Command $name -ErrorAction SilentlyContinue; if($cmd){$Compiler=$cmd.Source;break} }
if(-not $Compiler){throw "No C++20 compiler (g++, clang++, cl) found"}
$CompilerName=[IO.Path]::GetFileNameWithoutExtension($Compiler).ToLowerInvariant()
$CompilerDir=Split-Path -Parent $Compiler;$PrevPath=$env:PATH;$PrevLocation=Get-Location;$env:PATH="$CompilerDir;$PrevPath"
try {
  Set-Location $RootDir
  if($CompilerName -eq "cl"){
    & $Compiler /nologo /std:c++20 /O2 /W4 /EHsc $OfflineSrc /Fe:$OfflineExe
    if($LASTEXITCODE -ne 0){throw "offline_attacker_v400 compile failed ($LASTEXITCODE)"}
    & $Compiler /nologo /std:c++20 /O2 /W4 /EHsc $MemSrc /Fe:$MemExe
    if($LASTEXITCODE -ne 0){throw "mem_scrubber_probe_v400 compile failed ($LASTEXITCODE)"}
  }else{
    & $Compiler -std=c++20 -O3 -Wall -Wextra -pthread $OfflineSrc -o $OfflineExe
    if($LASTEXITCODE -ne 0){throw "offline_attacker_v400 compile failed ($LASTEXITCODE)"}
    & $Compiler -std=c++20 -O3 -Wall -Wextra -pthread $MemSrc -o $MemExe
    if($LASTEXITCODE -ne 0){throw "mem_scrubber_probe_v400 compile failed ($LASTEXITCODE)"}
  }
  $OfflineLines=& $OfflineExe $SingleFixture $DualFixture;if($LASTEXITCODE -ne 0){throw "offline_attacker_v400 failed ($LASTEXITCODE)"}
  $MemLines=& $MemExe;if($LASTEXITCODE -ne 0){throw "mem_scrubber_probe_v400 failed ($LASTEXITCODE)"}
  $Report=@("# SmartVault v4.0.0 C++20 Evaluation Report","",($OfflineLines -join [Environment]::NewLine),"---","",($MemLines -join [Environment]::NewLine)) -join [Environment]::NewLine
  [IO.File]::WriteAllText($ReportPath,$Report+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
  Write-Host $Report;Write-Host "Saved report to $ReportPath"
} finally {$env:PATH=$PrevPath;Set-Location $PrevLocation}