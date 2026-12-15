# Installs the released dependencies of tigr_tls into work/env (windows-x64) or work/env-linux (linux-x64)
# with `daomai install`. Dot-source it: . tests/deps.ps1; Ensure-Deps -Root $root -Target $Target -Daomai $daomai
$script:DepList = @('tigr_bytesutil-0.2.0', 'tigr_sha256-0.4.0', 'tigr_hmac-0.2.0', 'tigr_aead-0.2.0', 'tigr_x25519-0.2.0', 'tigr_p256-0.2.0', 'tigr_ed25519-0.2.0', 'tigr_asn1-0.2.0', 'tigr_net-0.3.0', 'tigr_win32-0.2.0')
# Needed from sibling checkouts: the RSA and P-384 verifiers have no release yet, and x509 needs the
# unreleased change that verifies certificate signatures with them.
$script:Siblings = @('tigr_x509', 'tigr_rsa', 'tigr_p384')

function Get-ModulesDir([string]$Root, [string]$Target) {
    if ($Target -like 'linux*') { return Join-Path $Root 'work\env-linux\modules' }
    return Join-Path $Root 'work\env\modules'
}

function Ensure-Deps([string]$Root, [string]$Target, [string]$Daomai) {
    $mods = Get-ModulesDir $Root $Target
    $envDir = Split-Path $mods -Parent
    if (-not (Test-Path (Join-Path $mods 'tigr_win32'))) {
        New-Item -ItemType Directory -Force $envDir | Out-Null
        Push-Location $envDir
        try {
            foreach ($d in $script:DepList) {
                & $Daomai install -y $d | Out-Host
                if ($LASTEXITCODE -ne 0) { throw "daomai install -y $d failed" }
            }
        } finally { Pop-Location }
    }
    if ($Target -like 'linux*') {
        # tigr_ed25519 0.1.7 does not build for linux-x64 (its SHA-512 uses u64 shifts, rotations and division that the
        # Linux back end rejects). Until it is fixed, the Linux checks use its SHA-512 from tigr_sha256 instead.
        $f = Join-Path $mods 'tigr_ed25519\sha512.tg'
        $text = [IO.File]::ReadAllText($f)
        if ($text -notmatch 'from sha2 import sha512') {
            [IO.File]::WriteAllText($f, "from sha2 import sha512`n", (New-Object Text.UTF8Encoding($false)))
            Write-Host 'patched the local copy of tigr_ed25519 (work/env-linux only): SHA-512 from tigr_sha256'
        }
    }
    return $mods
}

function Get-PathArgs([string]$Root, [string]$Target, [string]$Mods) {
    $osdir = if ($Target -like 'linux*') { 'os_linux' } else { 'os_windows' }
    $paths = @('--path', (Join-Path $Root 'tests\interop' | Join-Path -ChildPath $osdir), '--path', (Join-Path $Root 'tests\interop'), '--path', $Root, '--path', (Join-Path $Root 'tests'))
    foreach ($s in $script:Siblings) {
        $full = Join-Path (Split-Path $Root -Parent) $s
        if (-not (Test-Path $full)) { throw "missing sibling checkout $full" }
        $paths += @('--path', $full)
    }
    # An x509 release installed by an earlier run must not shadow the checkout.
    foreach ($d in Get-ChildItem $Mods -Directory | Where-Object { $_.Name -ne 'tigr_x509' }) { $paths += @('--path', $d.FullName) }
    return $paths
}
function Ensure-Fixtures([string]$Root) {
    $fx = Join-Path $Root 'work\fixtures'
    if (Test-Path (Join-Path $fx 'webpki_message.bin')) { return }
    $go = Get-Command go -ErrorAction SilentlyContinue
    if (-not $go) { throw 'The tests need throwaway test certificates, generated with Go (https://go.dev): install Go, or put the files of tests/interop/go/gencerts output into work/fixtures' }
    Push-Location (Join-Path $Root 'tests\interop\go')
    try { & go run ./gencerts $fx | Out-Host } finally { Pop-Location }
}