# Throwaway: the installer's question about the process log on real Windows, what it changes, what arrives, and what --uninstall puts back.
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; $script:Failed = 0
$PSDefaultParameterValues['Invoke-WebRequest:UseBasicParsing'] = $true
function Check($What, $Ok) { if ($Ok) { Write-Host "ok   $What" } else { Write-Host "FAIL $What"; $script:Failed = 1 } }
$W = Join-Path $env:RUNNER_TEMP 'w'; New-Item -ItemType Directory -Force "$W\dl" | Out-Null
Copy-Item "$env:AGENTDIR\Tum.Siem.Agent.exe" "$W\dl\agent.exe"; $Hash = (Get-FileHash "$W\dl\agent.exe" -Algorithm SHA256).Hash.ToLower()
Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "`n127.0.0.1 siem.test"
[IO.File]::WriteAllText("$W\Caddyfile", "{`n skip_install_trust`n auto_https disable_redirects`n}`nsiem.test {`n tls internal`n handle_path /dl/* {`n  root * `"$($W -replace '\\','/')/dl`"`n  file_server`n }`n handle {`n  reverse_proxy 127.0.0.1:5200`n }`n}`n")
Invoke-WebRequest 'https://github.com/caddyserver/caddy/releases/download/v2.10.2/caddy_2.10.2_windows_amd64.zip' -OutFile "$W\caddy.zip"; Expand-Archive "$W\caddy.zip" "$W\caddy" -Force
Start-Process "$W\caddy\caddy.exe" -ArgumentList "run --config `"$W\Caddyfile`" --adapter caddyfile" -RedirectStandardError "$W\caddy.log" -WindowStyle Hidden
Get-CimInstance Win32_OperatingSystem | ForEach-Object { Write-Host "$($_.Caption) $($_.Version) $($_.OSArchitecture)" }
$env:ASPNETCORE_ENVIRONMENT = 'Production'; $env:ASPNETCORE_URLS = 'http://127.0.0.1:5200'; $env:Siem__PublicBaseUrl = 'https://siem.test'; $env:Siem__StorageDirectory = "$W\data"
$env:Siem__SelfMonitoring__Enabled = 'false'; $env:Siem__NtpCheckEnabled = 'false'; $env:Auth__TokenLifetimeSeconds = '90000'
if (Test-Path "$env:SERVER\Tum.Siem.Server.exe") { Start-Process "$env:SERVER\Tum.Siem.Server.exe" -WorkingDirectory $env:SERVER -RedirectStandardOutput "$W\server.log" -RedirectStandardError "$W\server.err" -WindowStyle Hidden }
else { Start-Process dotnet -ArgumentList 'Tum.Siem.Server.dll' -WorkingDirectory $env:SERVER -RedirectStandardOutput "$W\server.log" -RedirectStandardError "$W\server.err" -WindowStyle Hidden }
$B = 'http://127.0.0.1:5200'; foreach ($i in 1..120) { try { Invoke-RestMethod $B/health | Out-Null; break } catch { Start-Sleep 1 } }
$T = (Invoke-RestMethod "$B/api/auth/login" -Method Post -ContentType application/json -Body (@{ username = 'admin'; password = $env:TUM_ADMIN_PASSWORD } | ConvertTo-Json)).token; $H = @{ Authorization = "Bearer $T" }
foreach ($i in 1..30) { if (Test-Path "$env:APPDATA\Caddy\pki\authorities\local\root.crt") { break }; try { Invoke-WebRequest https://siem.test/health | Out-Null } catch { }; Start-Sleep 1 }
Import-Certificate "$env:APPDATA\Caddy\pki\authorities\local\root.crt" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
$https = $false; foreach ($i in 1..60) { curl.exe -fsS --ssl-no-revoke https://siem.test/health | Out-Null; if ($LASTEXITCODE -eq 0) { $https = $true; break }; Start-Sleep 1 }; Check 'the HTTPS front answers' $https
$env:TUM_AGENT_BINARY_URL = 'https://siem.test/dl/agent.exe'; $env:TUM_AGENT_SHA256 = $Hash
$G = '{0CCE922B-69AE-11D9-BED3-505054503030}'; $K = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; $V = 'ProcessCreationIncludeCmdLine_Enabled'
function Audit { $f = "$W\a.csv"; Remove-Item $f -ErrorAction SilentlyContinue; auditpol /backup /file:$f | Out-Null; $l = Get-Content $f | Where-Object { $_ -match '0CCE922B' }; [int](($l -split ',')[-1]) }
function Get-CmdLine { $p = Get-ItemProperty $K -ErrorAction SilentlyContinue; if ($p -and $p.PSObject.Properties[$V]) { [string]$p.$V } else { 'absent' } }
function Base($a, $c) { auditpol /set /subcategory:$G "/success:$(if ($a -band 1) {'enable'} else {'disable'})" "/failure:$(if ($a -band 2) {'enable'} else {'disable'})" | Out-Null; if ($c -eq 'absent') { Remove-ItemProperty $K $V -ErrorAction SilentlyContinue } else { New-Item $K -Force | Out-Null; Set-ItemProperty $K $V ([int]$c) -Type DWord } }
Write-Host "as Windows came: audit $(Audit), command lines $(Get-CmdLine)"
$Exe = 'C:\Program Files\AlakAgent\alak-agent.exe'
function Script { $r = Invoke-RestMethod "$B/api/agents/enroll" -Method Post -Headers $H -ContentType application/json -Body '{"hostname":"windows-test","osPlatform":"windows"}'; $script:Id = $r.agent.agentId; [IO.File]::WriteAllText("$W\install.ps1", $r.windowsInstallCommand); "$W\install.ps1" }
function Native($block) { $e = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & $block 2>&1 | ForEach-Object { "$_" } | Out-String } finally { $script:ErrorActionPreference = $e } }
function Remove { Native { & $Exe --uninstall } | Write-Host; Start-Sleep 3; Remove-Item -Recurse -Force 'C:\Program Files\AlakAgent' -ErrorAction SilentlyContinue }

function Show-Log { # The stored log, packed, for a look at it elsewhere. All of it is made up.
  $m = New-Object IO.MemoryStream; $z = New-Object IO.Compression.GZipStream($m, [IO.Compression.CompressionMode]::Compress, $true)
  Get-ChildItem "$W\data" -Recurse -Filter 'tumlog_*.jsonl' | ForEach-Object { $i = [IO.File]::Open($_.FullName, 'Open', 'Read', 'ReadWrite'); $i.CopyTo($z); $i.Close() }; $z.Close()
  $b = [Convert]::ToBase64String($m.ToArray()); for ($i = 0; $i -lt $b.Length; $i += 4000) { Write-Host "LOGPART $($b.Substring($i, [Math]::Min(4000, $b.Length - $i)))" }
}
if ($env:QUICK) { # Only the log of a few minutes, to look for the cause of the alerts elsewhere.
  Base 0 'absent'; $env:TUM_AGENT_PROCESS_LOG = 'windows'; $s = Script; Native { powershell -NoProfile -ExecutionPolicy Bypass -File $s } | Write-Host
  Native { net user alaktmp 'Hunter2zz-A1' /add; net user alaktmp /delete; cmd.exe /c 'set PASS=Hunter2zz&&whoami /all'; curl.exe -s -u bob:Hunter2zz http://127.0.0.1:5200/health; powershell -NoProfile -Command "Get-Date # token=Hunter2zz" } | Out-Null
  Start-Sleep ([int]$env:WAIT_MIN * 60)
  $g = (Invoke-RestMethod "$B/api/alerts/groups?limit=200" -Headers $H).groups; $g | ForEach-Object { Write-Host "  $($_.occurrenceCount)x $($_.title)" }
  Show-Log
  exit 0
}
# 1. No answer and nobody to ask.
Base 0 'absent'; $env:TUM_AGENT_PROCESS_LOG = ''; $s = Script; $t0 = Get-Date
$o = Native { '' | powershell -NoProfile -ExecutionPolicy Bypass -File $s }; Check "unattended without an answer: installs, asks nothing, changes nothing ($([int]((Get-Date) - $t0).TotalSeconds) s)" ((Test-Path $Exe) -and (Audit) -eq 0 -and (Get-CmdLine) -eq 'absent' -and $o -match 'were not changed')
Check '--status says that starts are not visible' ((Native { & $Exe --status }) -match 'NOT visible')
# 2. A wrong answer, and Sysmon that is not there.
$env:TUM_AGENT_PROCESS_LOG = 'yes'; $s = Script; $o = Native { powershell -NoProfile -ExecutionPolicy Bypass -File $s }; Check 'a wrong value is refused and changes nothing' ($o -match 'must be windows, sysmon or none' -and (Audit) -eq 0 -and (Get-CmdLine) -eq 'absent')
$env:TUM_AGENT_PROCESS_LOG = 'sysmon'; $s = Script; $o = Native { powershell -NoProfile -ExecutionPolicy Bypass -File $s }; Check 'Sysmon chosen but not installed: says so, changes nothing' ($o -match 'Sysmon is not installed' -and (Audit) -eq 0 -and (Get-CmdLine) -eq 'absent')
Remove
# 3. Put back exactly: each start state, on, then uninstall.
foreach ($x in @(@(0, 'absent'), @(2, '0'), @(1, 'absent'), @(3, '1'))) {
  Base $x[0] $x[1]; $env:TUM_AGENT_PROCESS_LOG = 'windows'; $s = Script; $o = Native { powershell -NoProfile -ExecutionPolicy Bypass -File $s }; $a = Audit; $c = Get-CmdLine
  Check "from audit $($x[0]) / command lines $($x[1]): turned on (audit $a, command lines $c)" (($a -band 1) -eq 1 -and ($a -band 2) -eq ($x[0] -band 2) -and $c -eq '1' -and $o -match '\[OK\] Windows records every program start')
  Remove; Check "  and uninstall puts it back (audit $(Audit), command lines $(Get-CmdLine))" ((Audit) -eq $x[0] -and (Get-CmdLine) -eq $x[1])
}
# 4. The question, answered by hand in a real console window.
Base 0 'absent'; $env:TUM_AGENT_PROCESS_LOG = ''
foreach ($x in @(@('3', 0), @('', 0), @('9{ENTER}1', 1))) {
  $s = Script; Remove-Item "$W\done.txt", "$W\ask.txt" -ErrorAction SilentlyContinue
  [IO.File]::WriteAllText("$W\ask.ps1", "`$host.UI.RawUI.WindowTitle = 'ALAKASK'; Start-Transcript '$W\ask.txt' | Out-Null; try { & '$s' } catch { Write-Host `"ERROR `$_`" }; Stop-Transcript | Out-Null; 'x' | Set-Content '$W\done.txt'")
  if ($env:ASK -eq 'pty') { Native { & $env:PY "$PSScriptRoot\ask.py" "$W\ask.ps1" ($x[0] -replace '\{ENTER\}', "`r") } | Write-Host }
  else { $p = Start-Process conhost.exe -ArgumentList "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $W\ask.ps1" -PassThru; $keys = New-Object -ComObject WScript.Shell; $ok = $false; Start-Sleep 15; foreach ($i in 1..20) { if (Test-Path "$W\done.txt") { break }; $ok = $keys.AppActivate($p.Id) -or $keys.AppActivate('ALAKASK'); Start-Sleep 1; $keys.SendKeys("$($x[0]){ENTER}"); Start-Sleep 20 }; Write-Host "window found: $ok" }
  foreach ($i in 1..600) { if (Test-Path "$W\done.txt") { break }; Start-Sleep 1 }
  $o = Get-Content "$W\ask.txt" -Raw -ErrorAction SilentlyContinue; Check "the question is asked and '$($x[0])' gives audit $(Audit), command lines $(Get-CmdLine)" ($o -match 'How may ALAK see' -and (Audit) -eq $x[1] -and ((Get-CmdLine) -eq '1') -eq ($x[1] -eq 1) -and (Test-Path "$W\done.txt"))
  if ($x[1] -eq 0) { Remove }
}
# 5. What arrives, what is hidden, what alerts.
Write-Host (Native { & $Exe --status }); Start-Sleep 15
Native { net user alaktmp 'Hunter2zz-A1' /add; net user alaktmp /delete; cmd.exe /c 'set PASS=Hunter2zz&&whoami /all'; curl.exe -s -u bob:Hunter2zz http://127.0.0.1:5200/health; powershell -NoProfile -Command "Get-Date # token=Hunter2zz" } | Out-Null
function Logs($q) { Invoke-RestMethod "$B/api/logs/query?query=$([Uri]::EscapeDataString($q))&limit=100" -Headers $H | ConvertTo-Json -Depth 8 -Compress }
$seen = $false; foreach ($i in 1..150) { $r = Logs 'alaktmp'; if ($r -match 'net(1)?(\.exe)?\\?"? +user alaktmp') { $seen = $true; break }; Start-Sleep 2 }
Check 'a program start arrives with its command line' $seen; if (-not $seen) { Write-Host $r.Substring(0, [Math]::Min(1500, $r.Length)) }
Start-Sleep 10; $led = (Get-ChildItem "$W\data" -Recurse -Filter 'tumlog_*.jsonl' | ForEach-Object { $fs = [IO.File]::Open($_.FullName, 'Open', 'Read', 'ReadWrite'); $sr = New-Object IO.StreamReader $fs; $sr.ReadToEnd(); $sr.Close() }) -join "`n"
$n = [regex]::Matches($led, 'Hunter2zz').Count; Check "the made-up password is nowhere in the stored log ($n times)" ($n -eq 0); if ($n) { $led -split "`n" | Where-Object { $_ -match 'Hunter2zz' } | Select-Object -First 4 | ForEach-Object { Write-Host "    $($_.Substring(0, [Math]::Min(900, $_.Length)))" } }
(Invoke-RestMethod "$B/api/agents" -Headers $H).agents | Where-Object agentId -eq $script:Id | ForEach-Object { Write-Host "COLLECTORS $($_.collectors | ConvertTo-Json -Compress)" }
function Groups { (Invoke-RestMethod "$B/api/alerts/groups?limit=200" -Headers $H).groups }
Write-Host 'alerts after these commands:'; $all = @{}; Groups | ForEach-Object { $all[$_.groupId] = 1; Write-Host "  $($_.occurrenceCount)x $($_.title) ($($_.severityBand))" }
# 6. Ordinary time with the log on.
$t0 = Get-Date; while (((Get-Date) - $t0).TotalMinutes -lt 7) { Start-Sleep 20; foreach ($x in Groups) { if ($x.title -like 'Sensor silent*') { $all[$x.groupId] = 1 } } }
$p = Get-Process alak-agent; $c0 = $p.CPU; $t0 = Get-Date; $new = @{}; $e0 = (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $t0.AddMinutes(-1) } -ErrorAction SilentlyContinue | Measure-Object).Count
while (((Get-Date) - $t0).TotalMinutes -lt [int]$env:WAIT_MIN) { Start-Sleep 20; foreach ($x in Groups) { if (-not $all[$x.groupId]) { $new[$x.groupId] = $x } } }
$p.Refresh(); $min = ((Get-Date) - $t0).TotalMinutes; $n = (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $t0 } -ErrorAction SilentlyContinue | Measure-Object).Count
Write-Host ("MEASURED {0:n0} min, {1} program starts: agent {2:n2} % of one core, {3:n0} MB; {4} new alerts" -f $min, $n, (($p.CPU - $c0) / $min / 0.6), ($p.WorkingSet64 / 1MB), $new.Count)
$new.Values | ForEach-Object { Write-Host "  ALERT $($_.occurrenceCount)x $($_.title) ($($_.severityBand)) $($_ | ConvertTo-Json -Depth 4 -Compress | ForEach-Object { $_.Substring(0, [Math]::Min(700, $_.Length)) })" }
# 6b. Every Windows log that the agent reads and that wrote something meanwhile must have arrived.
$led = (Get-ChildItem "$W\data" -Recurse -Filter 'tumlog_*.jsonl' | ForEach-Object { $fs = [IO.File]::Open($_.FullName, 'Open', 'Read', 'ReadWrite'); $sr = New-Object IO.StreamReader $fs; $sr.ReadToEnd(); $sr.Close() }) -join "`n"
foreach ($g in @($new.Values | Where-Object { $_.title -match 'anomaly' })) { $sec = ([datetime]$g.lastSeenUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss'); $led -split "`n" | Where-Object { $_.Contains($sec) -and $_ -match '[^\s"=<>'']{24,}' } | Select-Object -First 8 | ForEach-Object { Write-Host "    NEAR $($_.Substring(0, [Math]::Min(1800, $_.Length)))" } }
[regex]::Matches($led, '.{0,160}[A-Za-z0-9+/=_-]{40,}') | Where-Object { $_.Value -match 'winevt|PayloadSanitized|Data' } | Group-Object { $v = $_.Value -replace '[0-9a-fA-F]{6,}|\d+', '#'; $v.Substring(0, [Math]::Min(90, $v.Length)) } | Sort-Object Count | Select-Object -First 40 | ForEach-Object { Write-Host "  TOKEN $($_.Count)x $($_.Group[0].Value)" }
[regex]::Matches($led, 'winevt://[^"\\|]+') | Group-Object Value | Sort-Object Count -Descending | ForEach-Object { Write-Host "  LOG $($_.Count)x $($_.Name)" }
# 7. 200 program starts as fast as they go.
$c0 = $p.CPU; $t0 = Get-Date; foreach ($i in 1..200) { cmd.exe /c "rem burst$i" }; $took = ((Get-Date) - $t0).TotalSeconds; Start-Sleep 25; $p.Refresh()
$cpu = $p.CPU - $c0; $t1 = Get-Date; do { $led = (Get-ChildItem "$W\data" -Recurse -Filter 'tumlog_*.jsonl' | ForEach-Object { $fs = [IO.File]::Open($_.FullName, 'Open', 'Read', 'ReadWrite'); $sr = New-Object IO.StreamReader $fs; $sr.ReadToEnd(); $sr.Close() }) -join "`n"; $got = ([regex]::Matches($led, 'rem burst(\d+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique).Count; if ($got -eq 200) { break }; Start-Sleep 10 } while (((Get-Date) - $t1).TotalSeconds -lt 300)
Write-Host ("all counted {0:n0} s after the last start" -f (25 + ((Get-Date) - $t1).TotalSeconds))
foreach ($x in Groups) { $new[$x.groupId] = $x }; $h = @($new.Values | Where-Object { $_.title -match 'high-entropy' }); Check "no alert about random characters ($($h.Count) groups)" ($h.Count -eq 0)
Check ("200 quick starts in {0:n1} s: {1} arrived; agent used {2:n1} s CPU, {3:n0} MB" -f $took, $got, $cpu, ($p.WorkingSet64 / 1MB)) ($got -eq 200)
Show-Log; Remove; Check 'after the last uninstall the settings are as at the start' ((Audit) -eq 0 -and (Get-CmdLine) -eq 'absent')
if ($script:Failed) { Write-Host 'SOME FAILED'; exit 1 }; Write-Host 'ALL OK: process log'; exit 0
