$ErrorActionPreference = "Stop"

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = & $vswhere -latest -property installationPath
if (-not $vsPath) {
    throw "Visual Studio installation not found."
}

$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
$srcDir = $PSScriptRoot
$outDir = Join-Path $srcDir "out"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$cmd = "`"$vcvars`" && cl /nologo /utf-8 /O2 /MT /EHsc /std:c++20 /DUNICODE /D_UNICODE /LD `"$srcDir\HelloBridgeCP.cpp`" /Fe:`"$outDir\HelloBridgeCP.dll`" /Fo:`"$outDir\HelloBridgeCP.obj`" /link /DEF:`"$srcDir\HelloBridgeCP.def`""
cmd /c $cmd
if ($LASTEXITCODE -ne 0) {
    throw "MSVC build failed with exit code $LASTEXITCODE"
}
Write-Host "Built: $outDir\HelloBridgeCP.dll"
