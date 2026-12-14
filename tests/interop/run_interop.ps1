# Live loopback interop: the Tigr TLS client and server against Go crypto/tls and rustls, both directions.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File tests/interop/run_interop.ps1 [-Platform windows|linux] [-Filter regex]
# Needs the fixtures (work/fixtures), the Tigr programs (tests/interop/build.ps1), the Go programs and the
# rustls programs (see tls/docs/testing.md). linux runs the same scenarios in WSL Debian.
param([string]$Platform = 'windows', [string]$Filter = '', [switch]$Verbose2)
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$fx = Join-Path $root 'work\fixtures'
$work = Join-Path $root 'work'
$bin = Join-Path $work 'bin'
$isLinux = $Platform -eq 'linux'
function P([string]$p) { if ($isLinux) { $d = $p.Substring(0,1).ToLower(); return "/mnt/$d" + ($p.Substring(2) -replace '\\','/') } else { return $p } }
$exe = if ($isLinux) { '' } else { '.exe' }
$tigrDir = Join-Path $bin ($(if ($isLinux) { 'linux-x64' } else { 'windows-x64' }))
$goDir = Join-Path $bin ($(if ($isLinux) { 'go-linux' } else { 'go' }))
$rustDir = Join-Path $bin ($(if ($isLinux) { 'rust-linux' } else { 'rust' }))
function Tool([string]$kind, [string]$role) {
  switch ($kind) {
    'tigr' { return Join-Path $tigrDir "tigr_$role$exe" }
    'go'   { return Join-Path $goDir "gotls_$role$exe" }
    'rust' { return Join-Path $rustDir "rtls_$role$exe" }
  }
}
function F([string]$name) { return P (Join-Path $fx $name) }

function Start-Tool([string]$kind, [string]$role, [string[]]$tail, [string]$outFile) {
  $exePath = P (Tool $kind $role)
  if ($kind -eq 'tigr') { $tail = @('@tigr') + $tail }
  if ($isLinux) { $all = @('-d','Debian','--',$exePath) + $tail; $f = 'wsl.exe' } else { $all = $tail; $f = $exePath }
  $errFile = $outFile + '.err'
  return Start-Process -FilePath $f -ArgumentList $all -PassThru -NoNewWindow -RedirectStandardOutput $outFile -RedirectStandardError $errFile
}
function Wait-Port([string]$portFile) {
  for ($i = 0; $i -lt 100; $i++) { if (Test-Path $portFile) { $pc = Get-Content $portFile -Raw; if ($pc -and $pc.Trim() -ne '') { return $pc.Trim() } }; Start-Sleep -Milliseconds 100 }
  return ''
}

$cases = New-Object Collections.Generic.List[object]
function Add-Case([string]$name, [string]$server, [string]$client, [hashtable]$s, [hashtable]$c, [string[]]$expectClient, [string[]]$expectServer, [int]$count = 1) {
  $cases.Add([pscustomobject]@{ Name = $name; Server = $server; Client = $client; S = $s; C = $c; EC = $expectClient; ES = $expectServer; Count = $count })
}
# server args per kind: cert, key, extra tokens
function SArgs($case, [string]$portFile) {
  $s = $case.S; $cert = F $s.cert; $key = F $s.key
  switch ($case.Server) {
    'go'   { $a = @('-cert',$cert,'-key',$key,'-portfile',(P $portFile),'-count',"$($case.Count)") }
    'rust' { $a = @('--cert',$cert,'--key',$key,'--portfile',(P $portFile),'--count',"$($case.Count)") }
    'tigr' { $a = @('--cert',$cert,'--key',$key,'--port-file',(P $portFile),'--count',"$($case.Count)") }
  }
  if ($s.ContainsKey('extra')) { $a += $s.extra[$case.Server] }
  return $a
}
function CArgs($case, [string]$port) {
  $c = $case.C; $root = $(if ($c.root) { F $c.root } else { '' }); $sni = $(if ($c.ContainsKey('sni')) { $c.sni } else { 'localhost' })
  switch ($case.Client) {
    'go'   { $a = @('-addr',"127.0.0.1:$port",'-sni',$sni) ; if ($c.root) { $a += @('-roots',$root) } }
    'rust' { $a = @('--addr',"127.0.0.1:$port",'--sni',$sni) ; if ($c.root) { $a += @('--roots',$root) } }
    'tigr' { $a = @("127.0.0.1:$port",$sni) ; if ($c.root) { $a += @('--roots',$root) } }
  }
  if ($c.ContainsKey('extra')) { $a += $c.extra[$case.Client] }
  return $a
}
function Both($v) { return @{ go = $v; rust = $v; tigr = $v } }
$none = @{ go = @(); rust = @(); tigr = @() }

# ---- Tigr client against Go and rustls servers ----------------------------------------------------
foreach ($srv in 'go', 'rust') {
  $okc = @('^OK first', '^ECHO ok', 'CLOSE clean')
  foreach ($k in 'p256', 'ed25519') {
    Add-Case "tigr client -> $srv server, $k certificate" $srv 'tigr' @{cert="server_$k.pem";key="server_$k.key"} @{root="ca_$k.pem"} $okc @('^OK|^LISTENING')
    Add-Case "tigr client -> $srv server, $k 3-level chain" $srv 'tigr' @{cert="chain_$k.pem";key="chain_leaf_$k.key"} @{root="ca_$k.pem"} $okc @('^OK|^LISTENING')
  }
  Add-Case "tigr client -> $srv server, P-256 leaf under Ed25519 root" $srv 'tigr' @{cert='server_p256_by_ed.pem';key='server_p256_by_ed.key'} @{root='ca_mixed_ed.pem'} $okc @('^OK|^LISTENING')
  Add-Case "tigr client -> $srv server, Ed25519 leaf under P-256 root" $srv 'tigr' @{cert='server_ed_by_p256.pem';key='server_ed_by_p256.key'} @{root='ca_mixed_p256.pem'} $okc @('^OK|^LISTENING')
  foreach ($su in @(@('1301','TLS_AES_128_GCM_SHA256'), @('1302','TLS_AES_256_GCM_SHA384'), @('1303','TLS_CHACHA20_POLY1305_SHA256'))) {
    Add-Case "tigr client -> $srv server, suite $($su[1])" $srv 'tigr' @{cert='server_p256.pem';key='server_p256.key'} @{root='ca_p256.pem';extra=(Both @('--suites',$su[0]))} @("suite=$($su[1])",'^ECHO ok','CLOSE clean') @('^OK|^LISTENING')
  }
  Add-Case "tigr client -> $srv server, P-256 key exchange" $srv 'tigr' @{cert='server_p256.pem';key='server_p256.key'} @{root='ca_p256.pem';extra=(Both @('--groups','17'))} @('group=23','^ECHO ok') @('^OK|^LISTENING')
  Add-Case "tigr client -> $srv server, ALPN h2" $srv 'tigr' @{cert='server_p256.pem';key='server_p256.key';extra=@{go=@('-alpn','h2,http/1.1');rust=@('--alpn','h2,http/1.1');tigr=@()}} @{root='ca_p256.pem';extra=(Both @('--alpn','h2'))} @('alpn=h2','^ECHO ok') @('alpn=h2')
  Add-Case "tigr client -> $srv server, 300000 bytes" $srv 'tigr' @{cert='server_p256.pem';key='server_p256.key'} @{root='ca_p256.pem';extra=(Both @('--bytes','300000'))} @('^ECHO ok 300000','CLOSE clean') @('bytes 300000')
  Add-Case "tigr client -> $srv server, KeyUpdate" $srv 'tigr' @{cert='server_p256.pem';key='server_p256.key'} @{root='ca_p256.pem';extra=(Both @('--keyupdate'))} @('KEYUPDATE ok','CLOSE clean') @('^OK|^LISTENING')
  Add-Case "tigr client -> $srv server, resumption" $srv 'tigr' @{cert='server_p256.pem';key='server_p256.key'} @{root='ca_p256.pem';extra=(Both @('--resume'))} @('RESUMED ok','resumed=True') @('^OK|^LISTENING') 2
  Add-Case "tigr client -> $srv server, client certificate" $srv 'tigr' @{cert='server_p256.pem';key='server_p256.key';extra=@{go=@('-clientauth',(F 'ca_p256.pem'));rust=@('--clientauth',(F 'ca_p256.pem'));tigr=@()}} @{root='ca_p256.pem';extra=(Both @('--client-cert',(F 'client_p256.pem'),'--client-key',(F 'client_p256.key')))} @('^ECHO ok') @('peercerts=1')
  # failures: the client must refuse
  foreach ($bad in @(@('expired','expired_p256','ca_p256','localhost'), @('wrong host name','wronghost_p256','ca_p256','localhost'), @('untrusted root','untrusted_p256','ca_p256','localhost'), @('expired Ed25519','expired_ed25519','ca_ed25519','localhost'), @('wrong host Ed25519','wronghost_ed25519','ca_ed25519','localhost'), @('untrusted Ed25519','untrusted_ed25519','ca_ed25519','localhost'))) {
    Add-Case "tigr client -> $srv server, FAIL $($bad[0])" $srv 'tigr' @{cert="$($bad[1]).pem";key="$($bad[1]).key"} @{root="$($bad[2]).pem"} @('^HSFAIL') @() 1
  }
  Add-Case "tigr client -> $srv server, pinned certificate without roots" $srv 'tigr' @{cert='untrusted_p256.pem';key='untrusted_p256.key'} @{root='';extra=(Both @('--pin-cert',(F 'untrusted_p256.pem')))} @('^ECHO ok') @('^OK|^LISTENING')
  Add-Case "tigr client -> $srv server, FAIL wrong pin" $srv 'tigr' @{cert='untrusted_p256.pem';key='untrusted_p256.key'} @{root='ca_p256.pem';extra=(Both @('--pin-cert',(F 'server_p256.pem')))} @('^HSFAIL') @()
  Add-Case "tigr client -> $srv server, FAIL TLS 1.2 only server" $srv 'tigr' @{cert='server_p256.pem';key='server_p256.key';extra=@{go=@('-maxver','12');rust=@('--maxver','12');tigr=@()}} @{root='ca_p256.pem'} @('^HSFAIL') @()
}
Add-Case "tigr client -> go server, HelloRetryRequest (server wants P-256)" 'go' 'tigr' @{cert='server_p256.pem';key='server_p256.key';extra=@{go=@('-curves','p256');rust=@();tigr=@()}} @{root='ca_p256.pem';extra=(Both @('--groups','1d,17'))} @('group=23','^ECHO ok') @('^OK|^LISTENING')

# ---- Go and rustls clients against the Tigr server ------------------------------------------------
foreach ($cli in 'go', 'rust') {
  $okc = @('^OK first', '^ECHO ok', 'CLOSE clean')
  $oks = @('^OK ', 'SERVED clean')
  foreach ($k in 'p256', 'ed25519') {
    Add-Case "$cli client -> tigr server, $k certificate" 'tigr' $cli @{cert="server_$k.pem";key="server_$k.key"} @{root="ca_$k.pem"} $okc $oks
    Add-Case "$cli client -> tigr server, $k 3-level chain" 'tigr' $cli @{cert="chain_$k.pem";key="chain_leaf_$k.key"} @{root="ca_$k.pem"} $okc $oks
  }
  Add-Case "$cli client -> tigr server, P-256 leaf under Ed25519 root" 'tigr' $cli @{cert='server_p256_by_ed.pem';key='server_p256_by_ed.key'} @{root='ca_mixed_ed.pem'} $okc $oks
  foreach ($su in @(@('1301','AES_128_GCM'), @('1302','AES_256_GCM'), @('1303','CHACHA20'))) {
    Add-Case "$cli client -> tigr server, suite $($su[1])" 'tigr' $cli @{cert='server_p256.pem';key='server_p256.key';extra=@{go=@();rust=@();tigr=@('--suites',$su[0])}} @{root='ca_p256.pem'} $okc @("suite=.*$($su[1])")
  }
  Add-Case "$cli client -> tigr server, ALPN h2" 'tigr' $cli @{cert='server_p256.pem';key='server_p256.key';extra=@{go=@();rust=@();tigr=@('--alpn','h2,http/1.1')}} @{root='ca_p256.pem';extra=@{go=@('-alpn','h2');rust=@('--alpn','h2');tigr=@('--alpn','h2')}} @('alpn=h2') @('alpn=h2')
  Add-Case "$cli client -> tigr server, 300000 bytes" 'tigr' $cli @{cert='server_p256.pem';key='server_p256.key'} @{root='ca_p256.pem';extra=@{go=@('-bytes','300000');rust=@('--bytes','300000');tigr=@()}} @('^ECHO ok 300000') @('SERVED clean bytes=300000')
  Add-Case "$cli client -> tigr server, client certificate required" 'tigr' $cli @{cert='server_p256.pem';key='server_p256.key';extra=@{go=@();rust=@();tigr=@('--client-auth',(F 'ca_p256.pem'))}} @{root='ca_p256.pem';extra=@{go=@('-cert',(F 'client_p256.pem'),'-key',(F 'client_p256.key'));rust=@('--cert',(F 'client_p256.pem'),'--key',(F 'client_p256.key'));tigr=@()}} @('^ECHO ok') @('peercerts=1')
  Add-Case "$cli client -> tigr server, resumption" 'tigr' $cli @{cert='server_p256.pem';key='server_p256.key'} @{root='ca_p256.pem';extra=@{go=@('-resume');rust=@('--resume');tigr=@()}} @('^OK second.*(resumed=true|Resumed)') @('resumed=true') 2
  Add-Case "$cli client -> tigr server, FAIL untrusted root (client must refuse)" 'tigr' $cli @{cert='untrusted_p256.pem';key='untrusted_p256.key'} @{root='ca_p256.pem'} @('^HSFAIL') @('^HSFAIL')
  Add-Case "$cli client -> tigr server, FAIL no client certificate" 'tigr' $cli @{cert='server_p256.pem';key='server_p256.key';extra=@{go=@();rust=@();tigr=@('--client-auth',(F 'ca_p256.pem'))}} @{root='ca_p256.pem'} @('HSFAIL|FAIL') @('^HSFAIL')
  Add-Case "$cli client -> tigr server, FAIL TLS 1.2 only client" 'tigr' $cli @{cert='server_p256.pem';key='server_p256.key'} @{root='ca_p256.pem';extra=@{go=@('-maxver','12');rust=@('--maxver','12');tigr=@()}} @('^HSFAIL') @('^HSFAIL')
}
Add-Case "go client -> tigr server, HelloRetryRequest (server wants P-256)" 'tigr' 'go' @{cert='server_p256.pem';key='server_p256.key';extra=@{go=@();rust=@();tigr=@('--groups','17')}} @{root='ca_p256.pem'} @('^ECHO ok') @('group=23')
Add-Case "go client -> tigr server, P-256 only client" 'tigr' 'go' @{cert='server_p256.pem';key='server_p256.key'} @{root='ca_p256.pem';extra=@{go=@('-curves','p256');rust=@();tigr=@()}} @('^ECHO ok') @('group=23')

# ---- run -------------------------------------------------------------------------------------------
New-Item -ItemType Directory -Force (Join-Path $work 'interop') | Out-Null
$pass = 0; $fail = 0; $rows = @()
foreach ($case in $cases) {
  if ($Filter -and $case.Name -notmatch $Filter) { continue }
  $tag = ($case.Name -replace '[^A-Za-z0-9]+', '_')
  $so = Join-Path $work "interop\$tag.srv.txt"; $co = Join-Path $work "interop\$tag.cli.txt"; $pf = Join-Path $work "interop\$tag.port"
  Remove-Item $pf, $so, $co -ErrorAction SilentlyContinue
  $sp = Start-Tool $case.Server 'server' (SArgs $case $pf) $so
  $port = Wait-Port $pf
  $ok = $true; $why = ''
  if ($port -eq '') { $ok = $false; $why = 'server did not start' }
  else {
    for ($round = 0; $round -lt $case.Count; $round++) {
      $cp = Start-Tool $case.Client 'client' (CArgs $case $port) ($co + ".$round")
      if (-not $cp.WaitForExit(60000)) { $cp.Kill(); $ok = $false; $why = 'client timed out' }
      if ($case.Count -gt 1 -and $round -lt $case.Count - 1) { }
      if ($case.Count -gt 1) { break }
    }
  }
  if (-not $sp.WaitForExit(15000)) { try { $sp.Kill() } catch {} }
  Start-Sleep -Milliseconds 100
  $cliText = ''; foreach ($f in Get-ChildItem "$co*" -ErrorAction SilentlyContinue) { $cliText += (Get-Content $f -Raw) }
  $srvText = ''; foreach ($f in Get-ChildItem "$so*" -ErrorAction SilentlyContinue) { $srvText += (Get-Content $f -Raw) }
  if ($ok) {
    foreach ($e in $case.EC) { if ($cliText -notmatch "(?m)$e") { $ok = $false; $why += "client output lacks /$e/; " } }
    foreach ($e in $case.ES) { if ($srvText -notmatch "(?m)$e") { $ok = $false; $why += "server output lacks /$e/; " } }
  }
  if ($ok) { $pass++; $rows += "PASS  $($case.Name)" } else { $fail++; $rows += "FAIL  $($case.Name)  [$why]"; if ($Verbose2 -or $true) { $rows += "      client: " + (($cliText -replace "\r?\n", ' | ')); $rows += "      server: " + (($srvText -replace "\r?\n", ' | ')) } }
}
# ---- hostile peers ------------------------------------------------------------------------------------
function Run-Hostile([string]$name, [scriptblock]$body) {
  if ($Filter -and $name -notmatch $Filter) { return }
  $r = & $body
  if ($r.ok) { $script:pass++; $script:rows += "PASS  $name" } else { $script:fail++; $script:rows += "FAIL  $name  [$($r.why)]"; $script:rows += "      detail: $($r.detail)" }
}
function Read-All([string]$prefix) { $s = ''; foreach ($f in Get-ChildItem "$prefix*" -ErrorAction SilentlyContinue) { $c = Get-Content $f -Raw; if ($c) { $s += $c } }; return $s }
function Evil-Path { return Join-Path $goDir "evil$exe" }
function Start-Evil([string[]]$a, [string]$out) {
  $exePath = P (Evil-Path)
  if ($isLinux) { $all = @('-d','Debian','--',$exePath) + $a; $f = 'wsl.exe' } else { $all = $a; $f = $exePath }
  return Start-Process -FilePath $f -ArgumentList $all -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError ($out + '.err')
}
$hd = Join-Path $work 'interop'
# fake servers against the Tigr client
foreach ($m in @(@('downgrade','2f','downgrade attempt (TLS 1.2 ServerHello with DOWNGRD sentinel) -> illegal_parameter'), @('tls12','46','TLS 1.2 ServerHello -> protocol_version'), @('http','0a','HTTP text instead of TLS -> unexpected_message'), @('bigrecord','16','oversized record header -> record_overflow'), @('oversize-hs','2f','handshake message of 16 MB -> illegal_parameter'), @('garbage','','garbage ServerHello body -> failure'), @('alert','','fatal alert from the server'), @('close','','server closes immediately'))) {
  Run-Hostile "tigr client <- hostile server: $($m[2])" {
    $pf = Join-Path $hd "evil_$($m[0]).port"; $so = Join-Path $hd "evil_$($m[0]).srv.txt"; $co = Join-Path $hd "evil_$($m[0]).cli.txt"
    Remove-Item $pf, $so, $co -ErrorAction SilentlyContinue
    $sp = Start-Evil @('fakeserver','-mode',$m[0],'-portfile',(P $pf)) $so
    $port = Wait-Port $pf
    $cp = Start-Tool 'tigr' 'client' @("127.0.0.1:$port",'localhost','--roots',(F 'ca_p256.pem')) $co
    if (-not $cp.WaitForExit(30000)) { $cp.Kill() }
    if (-not $sp.WaitForExit(10000)) { try { $sp.Kill() } catch {} }
    Start-Sleep -Milliseconds 100
    $ct = Read-All $co; $st = Read-All $so; $why = ''
    if ($ct -notmatch '(?m)^HSFAIL') { $why += 'client did not report HSFAIL; ' }
    if ($m[1] -ne '' -and $st -notmatch "REPLY 150303000202$($m[1])") { $why += "server did not see alert $($m[1]); " }
    @{ ok = ($why -eq ''); why = $why; detail = "client: $ct | server: $st" }
  }
}
# raw clients against the Tigr server
foreach ($m in @(@('garbage','0a','HTTP-like bytes -> unexpected_message'), @('http','0a','HTTP request to the TLS port -> unexpected_message'), @('bigrecord','16','oversized record -> record_overflow'), @('tls12hello','46','TLS 1.2 only ClientHello -> protocol_version'), @('badtype','0a','unknown record type -> unexpected_message'), @('finished-first','0a','Finished as first message -> unexpected_message'), @('oversize-hs','2f','handshake message of 16 MB -> illegal_parameter'), @('emptyhello','32','empty handshake record -> decode_error'), @('appdata','','application data before the handshake'), @('truncated','','ClientHello cut short then closed'))) {
  Run-Hostile "hostile client -> tigr server: $($m[2])" {
    $pf = Join-Path $hd "raw_$($m[0]).port"; $so = Join-Path $hd "raw_$($m[0]).srv.txt"; $co = Join-Path $hd "raw_$($m[0]).cli.txt"
    Remove-Item $pf, $so, $co -ErrorAction SilentlyContinue
    $sp = Start-Tool 'tigr' 'server' @('--cert',(F 'server_p256.pem'),'--key',(F 'server_p256.key'),'--port-file',(P $pf),'--count','1') $so
    $port = Wait-Port $pf
    $cp = Start-Evil @('rawclient','-addr',"127.0.0.1:$port",'-mode',$m[0]) $co
    if (-not $cp.WaitForExit(30000)) { $cp.Kill() }
    if (-not $sp.WaitForExit(15000)) { try { $sp.Kill() } catch {} }
    Start-Sleep -Milliseconds 100
    $ct = Read-All $co; $st = Read-All $so; $why = ''
    if ($st -notmatch '(?m)^HSFAIL') { $why += 'server did not report HSFAIL; ' }
    if ($m[1] -ne '' -and $ct -notmatch "REPLY 150303000202$($m[1])") { $why += "client did not receive alert $($m[1]); " }
    @{ ok = ($why -eq ''); why = $why; detail = "client: $ct | server: $st" }
  }
}
# a relay that corrupts one bit
foreach ($m in @(@('s2c', 330, 'bit flip in the server handshake flight -> client rejects'), @('s2c', 6000, 'bit flip in application data -> client rejects'), @('c2s', 300, 'bit flip in the client Finished -> server rejects'), @('c2s', 600, 'bit flip in client application data -> server rejects'))) {
  foreach ($srvKind in 'go', 'rust') {
    if ($m[0] -eq 'c2s') { $srvKind = 'tigr' }
    Run-Hostile "bit flip $($m[0])@$($m[1]) ($srvKind server, tigr client): $($m[2])" {
      $tag = "flip_$($m[0])_$($m[1])_$srvKind"
      $pf = Join-Path $hd "$tag.port"; $pp = Join-Path $hd "$tag.pport"; $so = Join-Path $hd "$tag.srv.txt"; $xo = Join-Path $hd "$tag.proxy.txt"; $co = Join-Path $hd "$tag.cli.txt"
      Remove-Item $pf, $pp, $so, $xo, $co -ErrorAction SilentlyContinue
      $sa = @()
      switch ($srvKind) { 'go' { $sa = @('-cert',(F 'server_p256.pem'),'-key',(F 'server_p256.key'),'-portfile',(P $pf),'-count','1') } 'rust' { $sa = @('--cert',(F 'server_p256.pem'),'--key',(F 'server_p256.key'),'--portfile',(P $pf),'--count','1') } 'tigr' { $sa = @('--cert',(F 'server_p256.pem'),'--key',(F 'server_p256.key'),'--port-file',(P $pf),'--count','1') } }
      $sp = Start-Tool $srvKind 'server' $sa $so
      $sport = Wait-Port $pf
      $fa = @('proxy','-target',"127.0.0.1:$sport",'-portfile',(P $pp))
      if ($m[0] -eq 's2c') { $fa += @('-flip-s2c',"$($m[1])") } else { $fa += @('-flip-c2s',"$($m[1])") }
      $xp = Start-Evil $fa $xo
      $pport = Wait-Port $pp
      $bytes = $(if ($m[1] -ge 1000) { '60000' } else { '600' })
      $cp = Start-Tool 'tigr' 'client' @("127.0.0.1:$pport",'localhost','--roots',(F 'ca_p256.pem'),'--bytes',$bytes) $co
      if (-not $cp.WaitForExit(30000)) { $cp.Kill() }
      if (-not $sp.WaitForExit(10000)) { try { $sp.Kill() } catch {} }
      if (-not $xp.WaitForExit(5000)) { try { $xp.Kill() } catch {} }
      Start-Sleep -Milliseconds 100
      $ct = Read-All $co; $st = Read-All $so; $xt = Read-All $xo; $why = ''
      if ($xt -notmatch 'FLIPPED') { $why += 'the relay did not flip a bit; ' }
      if ($ct -match '(?m)^ECHO ok' -and $ct -match 'CLOSE clean') { $why += 'the corruption went unnoticed; ' }
      @{ ok = ($why -eq ''); why = $why; detail = "client: $ct | server: $st | proxy: $xt" }
    }
    if ($m[0] -eq 'c2s') { break }
  }
}
$rows | ForEach-Object { Write-Host $_ }
Write-Host "interop ($Platform): $pass passed, $fail failed"
if ($fail -gt 0) { exit 1 }