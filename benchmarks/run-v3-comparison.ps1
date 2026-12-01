$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RootDir "benchmarks\output"
$JavaOut = Join-Path $RootDir "out\v3bench"
$CppSrc = Join-Path $RootDir "benchmarks\cpp-attacker-sim\attacker_sim.cpp"
$CppExe = Join-Path $OutDir "attacker_sim.exe"
$TraceFile = Join-Path $OutDir "attack_traces.tsv"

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

if (-not (Test-Path $TraceFile)) {
    $Compiler = Resolve-CppCompiler
    if (-not $Compiler) {
        throw "attack_traces.tsv not found and no C++17 compiler (g++ or clang++) was found."
    }
    $CompilerDir = Split-Path -Parent $Compiler
    $PrevPath = $env:PATH
    $env:PATH = "$CompilerDir;$PrevPath"
    try {
        & $Compiler -O3 -std=c++17 -pthread $CppSrc -o $CppExe
        if ($LASTEXITCODE -ne 0) {
            throw "C++ compilation failed with exit code $LASTEXITCODE"
        }
        & $CppExe --out-dir $OutDir | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "attacker_sim failed with exit code $LASTEXITCODE"
        }
    } finally {
        $env:PATH = $PrevPath
    }
}

$V2Files = Get-ChildItem -Path (Join-Path $RootDir "v2-core\src\com\smartvault\v2") -Filter "*.java" | ForEach-Object { $_.FullName }
$V3Files = Get-ChildItem -Path (Join-Path $RootDir "v3-core\src\com\smartvault\v3") -Filter "*.java" | ForEach-Object { $_.FullName }
$BenchFile = Join-Path $RootDir "benchmarks\java-eval\V3VsV2ClassifierBenchmark.java"

& javac --release 17 -d $JavaOut @V2Files @V3Files $BenchFile
if ($LASTEXITCODE -ne 0) {
    throw "javac failed with exit code $LASTEXITCODE"
}

& java -cp $JavaOut V3VsV2ClassifierBenchmark $TraceFile
if ($LASTEXITCODE -ne 0) {
    throw "V3VsV2ClassifierBenchmark failed with exit code $LASTEXITCODE"
}
