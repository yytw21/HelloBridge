# Regenerates THIRD_PARTY_NOTICES.txt in the repo root.
#   Windows part: cargo-about over the Rust workspace (config: about.toml, template: licenses/about.hbs)
#   Android + bundled fonts: licenses/android-and-fonts.txt (maintained by hand; update it when
#   android/app/build.gradle.kts dependencies change)
# Needs: cargo install cargo-about --locked --features cli
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $rust = Join-Path $env:TEMP "hellobridge-rust-notices.txt"
    cargo about generate --locked --fail licenses/about.hbs -o $rust
    if ($LASTEXITCODE -ne 0) { throw "cargo about failed ($LASTEXITCODE)" }

    $header = @"
HelloBridge - Third-Party Notices
=================================

HelloBridge itself is licensed under the MIT License (see LICENSE).

HelloBridge's Windows programs (hellobridge-gui.exe, hellobridge-service.exe,
hellobridge-cli.exe) and Android app include third-party open-source software.
Their copyright notices and license texts are reproduced below, as those
licenses require. HelloBridgeCP.dll uses only the Windows SDK and the MSVC
runtime.

################################################################################
# Windows programs (Rust crates)
################################################################################

Where a crate offers a choice of licenses (e.g. "MIT OR Apache-2.0"), it is listed
below under the one license it is used under.

License summary:
"@
    $out = $header + "`n" + (Get-Content $rust -Raw -Encoding UTF8) + "`n" +
           (Get-Content (Join-Path $PSScriptRoot "android-and-fonts.txt") -Raw -Encoding UTF8)
    $out = $out -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText((Join-Path $root "THIRD_PARTY_NOTICES.txt"), $out, (New-Object System.Text.UTF8Encoding $false))
    Write-Host "Wrote THIRD_PARTY_NOTICES.txt"
} finally {
    Pop-Location
}
