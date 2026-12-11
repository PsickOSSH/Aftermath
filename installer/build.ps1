# Builds the programs, then the installer, into the dist\ folder.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot

$iscc = @(
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) {
    throw 'Inno Setup 6 not found. Install it with: winget install JRSoftware.InnoSetup'
}

cargo build --release --manifest-path "$root\Cargo.toml"
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed.' }

# The version comes from the app's Cargo.toml.
$version = (Select-String -Path "$root\crates\gui\Cargo.toml" -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value

& $iscc "/DAppVersion=$version" "$PSScriptRoot\aftermath.iss"
if ($LASTEXITCODE -ne 0) { throw 'Installer creation failed.' }

Write-Host "Done: $root\dist\Aftermath-Setup-$version.exe"
