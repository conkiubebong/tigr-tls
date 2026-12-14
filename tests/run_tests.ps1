# Builds each test natively and runs it. Needs daomai on PATH (or -Daomai / $env:DAOMAI) and network access once,
# to install the released dependencies (see tests/deps.ps1).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/run_tests.ps1                 Windows x64, unit tests
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/run_tests.ps1 -Target linux-x64   Linux x64 in WSL Debian
#   ... -Interop   also run the live interop matrix (needs Go and cargo, see tls/docs/testing.md)
param([string]$Target = 'windows-x64', [string]$Daomai = '', [switch]$Interop)
$root = Split-Path $PSScriptRoot -Parent
if (-not $Daomai) { $Daomai = if ($env:DAOMAI) { $env:DAOMAI } else { 'daomai' } }
. (Join-Path $PSScriptRoot 'deps.ps1')
Set-Location $root
$mods = Ensure-Deps $root $Target $Daomai
Ensure-Fixtures $root
$paths = Get-PathArgs $root $Target $mods
$isLinux = $Target -like 'linux*'
$out = Join-Path $root "work\bin\$Target"
New-Item -ItemType Directory -Force $out | Out-Null
$failed = 0
foreach ($t in 'test_rfc8448', 'test_handshake', 'test_protocol', 'test_webpki', 'test_fuzz') {
    $exe = Join-Path $out ($t + $(if ($isLinux) { '' } else { '.exe' }))
    Write-Host "== $t ($Target)"
    & $Daomai build "tests/$t.tg" @paths --target $Target --release -o $exe
    if ($LASTEXITCODE -ne 0) { $failed++; continue }
    if ($isLinux) {
        $rootWsl = '/mnt/' + $root.Substring(0, 1).ToLower() + ($root.Substring(2) -replace '\\', '/')
        & wsl.exe -d Debian --cd $rootWsl -- "./work/bin/$Target/$t"
    } else {
        & $exe
    }
    if ($LASTEXITCODE -ne 0) { $failed++ }
}
if ($Interop) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'interop\build.ps1') -Target $Target -Daomai $Daomai
    if ($LASTEXITCODE -ne 0) { $failed++ } else {
        & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'interop\run_interop.ps1') -Platform $(if ($isLinux) { 'linux' } else { 'windows' })
        if ($LASTEXITCODE -ne 0) { $failed++ }
    }
}
if ($failed -gt 0) { Write-Host "FAILED: $failed step(s)"; exit 1 }
Write-Host 'ALL TESTS PASSED'