# Builds a Tigr file natively (--release unless -Debug) against the sibling dependency checkouts or
# an installed set (work/env/modules) and runs it.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File tests/tg.ps1 <file.tg> [-Target windows-x64|linux-x64] [-Run] [args...]
param([Parameter(Mandatory=$true)][string]$File, [string]$Target = '', [switch]$NoRun, [string]$Daomai = '', [Parameter(ValueFromRemainingArguments=$true)]$Rest)
$root = Split-Path $PSScriptRoot -Parent
if (-not $Daomai) { $Daomai = if ($env:DAOMAI) { $env:DAOMAI } else { 'daomai' } }
$mods = Join-Path $root 'work\env\modules'; if (-not (Test-Path (Join-Path $root 'work\fixtures'))) { Write-Host 'generate the test certificates first: tests/run_tests.ps1 does it' }
$paths = @('--path', $root, '--path', (Join-Path $root 'tests'))
if (Test-Path $mods) { foreach ($d in Get-ChildItem $mods -Directory) { $paths += @('--path', $d.FullName) } }
$name = [IO.Path]::GetFileNameWithoutExtension($File)
$out = Join-Path $root "work\bin"
New-Item -ItemType Directory -Force $out | Out-Null
$ext = if ($Target -like 'linux*') { '' } else { '.exe' }
$exe = Join-Path $out "$name$ext"
$targs = @(); if ($Target) { $targs = @('--target', $Target) }
& $Daomai build $File @paths @targs --release -o $exe
if ($LASTEXITCODE -ne 0) { exit 1 }
if ($NoRun) { exit 0 }
& $exe @Rest
exit $LASTEXITCODE
