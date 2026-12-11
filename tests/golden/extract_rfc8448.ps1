# Extracts the hex blobs of the RFC 8448 traces into tests/vectors/rfc8448.txt (one "key hex" line each).
# Key: <section>|<role>|<heading>|<label>#<n>. Downloads the RFC text unless -Rfc points at a local copy.
param([string]$Rfc = '', [string]$Out = '')
$root = Split-Path $PSScriptRoot -Parent
if (-not $Out) { $Out = Join-Path $root 'vectors\rfc8448.txt' }
if (-not $Rfc) { $Rfc = Join-Path ([IO.Path]::GetTempPath()) 'rfc8448.txt'; Invoke-WebRequest https://www.rfc-editor.org/rfc/rfc8448.txt -OutFile $Rfc -UseBasicParsing }
$lines = Get-Content $Rfc
$section = ''; $role = ''; $heading = ''; $counts = @{}; $res = New-Object Collections.Generic.List[string]
$curKey = $null; $hex = ''
function Flush { if ($script:curKey) { $script:res.Add("$($script:curKey) $($script:hex)"); $script:curKey = $null; $script:hex = '' } }
foreach ($l in $lines) {
  if ($l -match '^(\d+)\.\s+\S') { Flush; $section = $Matches[1]; continue }
  if ($l -match '^\s+\{(client|server)\}\s+(.*?):?\s*$') { Flush; $role = $Matches[1]; $heading = ($Matches[2] -replace '\s+', ' ').Trim(':'); continue }
  if ($l -match '^\s{6}([A-Za-z][A-Za-z0-9 ()\-"]*?)\s*\((\d+) octets\):\s*(.*)$') {
    Flush
    $label = $Matches[1].Trim(); $rest = $Matches[3]; if ($rest -match '\(empty\)') { $rest = '' }
    $k = "$section|$role|$heading|$label"
    if ($counts.ContainsKey($k)) { $counts[$k]++ } else { $counts[$k] = 1 }
    $curKey = (($k -replace ' ', '_') -replace '"', '') + "#" + $counts[$k]
    $hex = (($rest -replace '[^0-9a-f ]', '') -replace '\s+', '')
    continue
  }
  if ($curKey) {
    if ($l -match '^\s{9}([0-9a-f]{2}( [0-9a-f]{2})*)\s*$') { $hex += ($Matches[1] -replace ' ', ''); continue }
    if ($l -match '^\s*$' -or $l -match '^Thomson|^RFC 8448') { continue }
    Flush
  }
}
Flush
[IO.File]::WriteAllLines($Out, $res, (New-Object Text.UTF8Encoding($false)))
Write-Host "$($res.Count) vectors -> $Out"
