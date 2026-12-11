# Builds the Tigr interop programs (or one source file with -Source) for a target into work/bin/<target>/.
param([string]$Target = 'windows-x64', [string]$Daomai = '', [string]$Source = '')
$here = $PSScriptRoot
$root = Split-Path (Split-Path $here -Parent) -Parent
if (-not $Daomai) { $Daomai = if ($env:DAOMAI) { $env:DAOMAI } else { 'daomai' } }
. (Join-Path $root 'tests\deps.ps1')
$mods = Ensure-Deps $root $Target $Daomai
$paths = Get-PathArgs $root $Target $mods
$out = Join-Path $root "work\bin\$Target"
New-Item -ItemType Directory -Force $out | Out-Null
$ext = if ($Target -like 'linux*') { '' } else { '.exe' }
if ($Source) {
    $name = [IO.Path]::GetFileNameWithoutExtension($Source)
    & $Daomai build (Join-Path $root $Source) @paths --target $Target --release -o (Join-Path $out "$name$ext")
    if ($LASTEXITCODE -ne 0) { exit 1 }
    Write-Host "built $name into $out"
    exit 0
}
foreach ($p in 'tigr_client', 'tigr_server') {
    & $Daomai build (Join-Path $here "$p.tg") @paths --target $Target --release -o (Join-Path $out "$p$ext")
    if ($LASTEXITCODE -ne 0) { exit 1 }
}
Write-Host "built into $out"