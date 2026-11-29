$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RootDir "benchmarks\output"
$JavaOut = Join-Path $RootDir "out\bench"
$CppSrc = Join-Path $RootDir "benchmarks\cpp-attacker-sim\attacker_sim.cpp"
$CppExe = Join-Path $OutDir "attacker_sim.exe"
$TraceFile = Join-Path $OutDir "attack_traces.tsv"
$ReportPath = Join-Path $OutDir "benchmark_report.md"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $JavaOut | Out-Null

function Resolve-CppCompiler {
    foreach ($cmd in @("g++", "clang++")) {
        $found = Get-Command $cmd -ErrorAction SilentlyContinue
        if ($found) {
            return $found.Source
        }
    }
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Programs\CLion\bin\mingw\bin\g++.exe"),
        "C:\msys64\ucrt64\bin\g++.exe",
        "C:\msys64\mingw64\bin\g++.exe",
        "C:\mingw64\bin\g++.exe",
        "C:\Program Files\LLVM\bin\clang++.exe"
    )
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path $candidate)) {
            return $candidate
        }
    }
    return $null
}

$Compiler = Resolve-CppCompiler
if (-not $Compiler) {
    throw "No C++17 compiler (g++ or clang++) found on PATH or standard Windows locations."
}

$CompilerDir = Split-Path -Parent $Compiler
$PrevPath = $env:PATH
$env:PATH = "$CompilerDir;$PrevPath"

try {
    & $Compiler -O3 -std=c++17 -pthread $CppSrc -o $CppExe
    if ($LASTEXITCODE -ne 0) {
        throw "C++ compilation failed with exit code $LASTEXITCODE"
    }

    $CppLines = & $CppExe --out-dir $OutDir
    if ($LASTEXITCODE -ne 0) {
        throw "attacker_sim failed with exit code $LASTEXITCODE"
    }
    $CppReport = ($CppLines -join [Environment]::NewLine)

    $MarkovSrc = Join-Path $RootDir "v2-core\src\com\smartvault\v2\MarkovSequenceAnalyzer.java"
    $BenchSrc = Join-Path $RootDir "benchmarks\java-eval\ClassifierBenchmark.java"
    & javac --release 17 -d $JavaOut $MarkovSrc $BenchSrc
    if ($LASTEXITCODE -ne 0) {
        throw "javac failed with exit code $LASTEXITCODE"
    }

    $JavaLines = & java -cp $JavaOut ClassifierBenchmark $TraceFile
    if ($LASTEXITCODE -ne 0) {
        throw "ClassifierBenchmark failed with exit code $LASTEXITCODE"
    }
    $JavaReport = ($JavaLines -join [Environment]::NewLine)

    $CombinedReport = @"
# SmartVault v2.2.0 Benchmark Report

$CppReport

---

$JavaReport
"@

    [System.IO.File]::WriteAllText($ReportPath, $CombinedReport + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host $CombinedReport
    Write-Host ""
    Write-Host "Saved report to $ReportPath"
} finally {
    $env:PATH = $PrevPath
}
