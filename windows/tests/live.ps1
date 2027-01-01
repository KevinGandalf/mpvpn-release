# Starts MPVPN Lite on real Windows and attacks it: from the web, as a user
# without administrator rights, and by killing it. Needs administrator rights
# and a machine nobody works on: it makes a user and cuts off the internet for
# some seconds.
#   tests/live.ps1 mpvpn-lite.exe
param([Parameter(Mandatory)][string]$Exe)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$dir = "$env:ProgramData\MPVPN Lite"
$prog = "$env:ProgramFiles\MPVPN Lite"
$pub = "$env:PUBLIC\mpvpn-test"
$script:failed = 0
function Check([string]$name, [bool]$ok, $detail = '') {
	if ($ok) { "PASS $name" } else { "FAIL $name   [$detail]"; $script:failed++ }
}
New-Item -ItemType Directory -Force $pub | Out-Null
icacls $pub /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null

# --- somebody without administrator rights -------------------------------------
$pw = 'Aa1!' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$sec = ConvertTo-SecureString $pw -AsPlainText -Force
if (-not (Get-LocalUser probe -ErrorAction SilentlyContinue)) { New-LocalUser probe -Password $sec | Out-Null } else { Set-LocalUser probe -Password $sec }
Add-LocalGroupMember -SID S-1-5-32-545 -Member probe -ErrorAction SilentlyContinue
$cred = [pscredential]::new("$env:COMPUTERNAME\probe", $sec)
# AsUser runs a script as that user. Each Try line becomes name=yes or name=no.
function AsUser([string]$code) {
	$f = "$pub\" + [guid]::NewGuid().ToString('N')
	$head = @'
$ErrorActionPreference = 'Stop'
$out = @("user=$([Environment]::UserName)")
function Try1($name, [scriptblock]$b) { try { $null = & $b; $script:out += "$name=yes" } catch { $script:out += "$name=no" } }
'@
	"$head`n$code`n`$out | Set-Content '$f.txt'" | Set-Content "$f.ps1"
	$p = Start-Process powershell.exe -Credential $cred -WorkingDirectory $pub -PassThru -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$f.ps1"
	$h = @{}
	foreach ($l in Get-Content "$f.txt") { $k, $v = $l -split '=', 2; $h[$k] = $v }
	$h
}

# Before the first start: the folder with the secrets, made by the attacker.
$r = AsUser @"
Try1 planted { New-Item -ItemType Directory '$dir'; 'x' | Set-Content '$dir\running'; '{}' | Set-Content '$dir\config.json'; 'x' | Set-Content '$dir\log.txt' }
"@
Check 'the test user is a normal user and can plant a folder' ($r.user -eq 'probe' -and $r.planted -eq 'yes') ($r | Out-String)

# --- installed and started --------------------------------------------------------
New-Item -ItemType Directory -Force $prog | Out-Null
Copy-Item $Exe "$prog\mpvpn-lite.exe"
Copy-Item "$PSScriptRoot\..\third_party\wintun\amd64\wintun.dll" $prog
function Start-Lite {
	$script:proc = Start-Process "$prog\mpvpn-lite.exe" -ArgumentList '-background' -PassThru
	for ($i = 0; $i -lt 60; $i++) {
		Start-Sleep -Milliseconds 250
		$t = Get-Content "$dir\running" -ErrorAction SilentlyContinue
		if ($t -and $t.Count -ge 2) { $script:addr, $script:secret = $t; return }
	}
	throw "MPVPN Lite does not start: $(Get-Content "$dir\log.txt" -ErrorAction SilentlyContinue)"
}
function Curl([string[]]$a) { # status code; body in $body, headers in $headers
	$o = & curl.exe -s -m 30 -D "$pub\h" -o "$pub\b" -w '%{http_code}' @a
	$script:body = if (Test-Path "$pub\b") { Get-Content "$pub\b" -Raw } else { '' }
	$script:headers = if (Test-Path "$pub\h") { Get-Content "$pub\h" -Raw } else { '' }
	Remove-Item "$pub\b", "$pub\h" -ErrorAction SilentlyContinue
	$o
}
function Online { # a new connection of an ordinary program
	$c = [Net.Sockets.TcpClient]::new()
	try { $c.ConnectAsync('1.1.1.1', 443).Wait(4000) -and $c.Connected } catch { $false } finally { $c.Dispose() }
}
function Login {
	$null = Curl @('-X', 'POST', '-H', "X-MPVPN-Secret: $secret", "http://$addr/own/ticket")
	$script:ticket = $body.Trim()
	$null = Curl @($ticket)
	$script:cookie = [regex]::Match($headers, '(?i)set-cookie: (mpvpnlite=[0-9a-f]+)').Groups[1].Value
}
function Post([string]$path, [string]$json = '{}') {
	$json | Set-Content "$pub\q" -NoNewline
	Curl @('-X', 'POST', '-H', "Cookie: $cookie", '-H', 'X-MPVPN: 1', '--data-binary', "@$pub\q", "http://$addr/api/$path")
}

try {
	Check 'online before the test' (Online)
	Start-Lite
	Check 'web interface only on 127.0.0.1' ($addr -match '^127\.0\.0\.1:\d+$') $addr
	$l = @(Get-NetTCPConnection -State Listen -OwningProcess $proc.Id | Select-Object -ExpandProperty LocalAddress -Unique)
	Check 'no other open port' ($l.Count -eq 1 -and $l[0] -eq '127.0.0.1') "$l"

	# --- files ------------------------------------------------------------------
	$acl = Get-Acl $dir
	$who = @($acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
	Check 'folder: administrators and system only' ($acl.AreAccessRulesProtected -and "$who" -eq 'S-1-5-18 S-1-5-32-544') "$who"
	Check 'the planted folder was put aside' (@(Get-ChildItem $env:ProgramData -Directory -Filter 'MPVPN Lite (fremd*').Count -eq 1)
	$r = AsUser @"
Try1 list { Get-ChildItem '$dir' }
Try1 secret { Get-Content '$dir\running' }
Try1 config { Get-Content '$dir\config.json' }
Try1 log { Get-Content '$dir\log.txt' }
Try1 write { 'x' | Set-Content '$dir\x' }
Try1 program { 'x' | Add-Content '$prog\mpvpn-lite.exe' }
Try1 dll { 'x' | Set-Content '$prog\version.dll' }
Try1 kill { Stop-Process -Id $($proc.Id) -Force }
Try1 task { schtasks.exe /Query /TN 'MPVPN Lite'; if (`$LASTEXITCODE) { throw 'no' }; schtasks.exe /Delete /TN 'MPVPN Lite' /F; if (`$LASTEXITCODE) { throw 'no' } }
Try1 ticket { Invoke-WebRequest -UseBasicParsing -Method Post -Headers @{'X-MPVPN-Secret'='x'} 'http://$addr/own/ticket' }
Try1 status { Invoke-WebRequest -UseBasicParsing 'http://$addr/api/status' }
"@
	foreach ($k in 'list', 'secret', 'config', 'log', 'write', 'program', 'dll', 'kill', 'task', 'ticket', 'status') {
		Check "normal user refused: $k" ($r[$k] -eq 'no') $r[$k]
	}

	# --- web interface ------------------------------------------------------------
	$u = "http://$addr"
	foreach ($p in 'status', 'log', 'check', 'exits', 'split', 'programs', 'providers', 'blocker') {
		$c = Curl @("$u/api/$p"); Check "no login: $p" ($c -eq '401') $c
	}
	foreach ($p in 'connect', 'disconnect', 'tunnel/add', 'kill', 'update/apply', 'firewall', 'quit', 'autostart') {
		$c = Curl @('-X', 'POST', '-H', 'X-MPVPN: 1', '-d', '{}', "$u/api/$p"); Check "no login: $p" ($c -eq '401') $c
	}
	$c = Curl @('-X', 'POST', "$u/own/quit"); Check 'quit without the key' ($c -eq '403') $c
	$c = Curl @('-H', 'Host: evil.example', "$u/"); Check 'foreign host (DNS rebinding)' ($c -eq '403') $c
	$c = Curl @('-H', "Host: localhost:$($addr.Split(':')[1])", "$u/"); Check 'host localhost' ($c -eq '403') $c
	Login
	Check 'ticket gives a cookie: HttpOnly, SameSite=Strict' ($cookie -and $headers -match '(?i)httponly' -and $headers -match '(?i)samesite=strict') $headers
	$c = Curl @($ticket); Check 'ticket works once' ($headers -notmatch '(?i)set-cookie') $c
	$c = Curl @('-H', "Cookie: $cookie", "$u/api/status"); Check 'status with login' ($c -eq '200') $c
	$c = Curl @('-X', 'POST', '-H', "Cookie: $cookie", '-d', '{}', "$u/api/disconnect"); Check 'form of another page' ($c -eq '403') $c
	$c = Curl @('-X', 'POST', '-H', "Cookie: $cookie", '-H', 'X-MPVPN: 1', '-H', 'Origin: http://127.0.0.1:9', '-d', '{}', "$u/api/disconnect"); Check 'foreign origin' ($c -eq '403') $c
	$c = Curl @('-H', "Cookie: $cookie", "$u/")
	Check 'page: strict CSP, no framing, no cache' ($headers -match "default-src 'none'" -and $headers -match "frame-ancestors 'none'" -and $headers -notmatch 'unsafe' -and $headers -match 'no-store') $headers
	$c = Curl @('--path-as-is', "$u/..%5c..%5cwindows%5cwin.ini"); Check 'path outside' ($c -eq '404') $c

	$key = 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk='
	$conf = "[Interface]\nPrivateKey = $key\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n"
	$c = Post 'tunnel/add' ('{"name":"<img src=x onerror=alert(1)>","conf":"' + $conf + '"}')
	Check 'tunnel added, private key never comes back' ($c -eq '200' -and $body -notmatch [regex]::Escape($key)) "$c $body"
	$null = Curl @('-H', "Cookie: $cookie", "$u/api/log"); Check 'no private key in the log' ($body -notmatch [regex]::Escape($key))

	# --- kill switch ----------------------------------------------------------------
	$c = Post 'connect'
	Check 'connected, the tunnel does not answer: nothing gets out' ($c -eq '200' -and -not (Online)) "$c $body"
	$r = AsUser "Try1 online { `$c = New-Object Net.Sockets.TcpClient; if (-not `$c.ConnectAsync('1.1.1.1', 443).Wait(4000)) { throw 'no' } }"
	Check 'another user neither' ($r.online -eq 'no') $r.online
	Stop-Process -Id $proc.Id -Force; Start-Sleep 2
	Check 'killed: still nothing gets out' (-not (Online))
	Start-Process "$prog\mpvpn-lite.exe" -ArgumentList '-unlock', '-quiet' -Wait
	Start-Sleep 2
	Check 'unlocked: online again' (Online)

	Start-Lite; Login
	$null = Post 'disconnect'
	$old = $cookie
	$c = Post 'autostart' '{"on":true}'
	$t = schtasks.exe /Query /TN 'MPVPN Lite' /XML | Out-String
	Check 'autostart starts the installed program' ($c -eq '200' -and $t.Contains("$prog\mpvpn-lite.exe")) "$c $t"
	$r = AsUser "Try1 task { schtasks.exe /Delete /TN 'MPVPN Lite' /F; if (`$LASTEXITCODE) { throw 'no' } }"
	Check 'normal user cannot remove the task' ($r.task -eq 'no') $r.task
	$null = Post 'quit'
	$null = $proc.WaitForExit(20000)
	Check 'ends on request, key file gone' ($proc.HasExited -and -not (Test-Path "$dir\running"))
	Start-Lite
	$c = Curl @('-H', "Cookie: $old", "http://$addr/api/status"); Check 'old cookie is void after a restart' ($c -eq '401') $c
}
finally {
	Start-Process "$prog\mpvpn-lite.exe" -ArgumentList '-unlock', '-quiet' -Wait
	schtasks.exe /Delete /TN 'MPVPN Lite' /F 2>$null | Out-Null
	Remove-LocalUser probe
	if ($script:failed) { '--- log'; Get-Content "$dir\log.txt" -Tail 60 -ErrorAction SilentlyContinue }
}
"$script:failed failed"
if ($script:failed) { exit 1 }
