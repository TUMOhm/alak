# Throwaway: a real 2.2.0 agent, installed by the real 2.2.0 server, becomes the new agent.
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; $script:Failed = 0
function Check($What, $Ok) { if ($Ok) { Write-Host "ok   $What" } else { Write-Host "FAIL $What"; $script:Failed = 1 } }
$W = Join-Path $env:RUNNER_TEMP 'w'; New-Item -ItemType Directory -Force "$W\dl", "$W\bak" | Out-Null
$M = (Get-ChildItem $env:ASSETS -Recurse -Filter agent-manifest.json | Select-Object -First 1).FullName; Copy-Item "$(Split-Path $M)\tum-siem-agent-*-win-x64.exe" "$W\dl"; Copy-Item $env:NEWAGENT "$W\dl\alak-agent-3.0.0-win-x64.exe"
$New = "$W\dl\alak-agent-3.0.0-win-x64.exe"; $U8 = New-Object Text.UTF8Encoding $false
$j = Get-Content $M -Raw | ConvertFrom-Json; foreach ($a in $j.artifacts.PSObject.Properties) { $a.Value.url = 'https://siem.test/dl/' + $a.Value.url.Split('/')[-1] }; [IO.File]::WriteAllText("$W\old.json", ($j | ConvertTo-Json -Depth 6), $U8)
$j.version = '3.0.0'; $x = $j.artifacts.'win-x64'; $x.url = 'https://siem.test/dl/alak-agent-3.0.0-win-x64.exe'; $x.sha256 = (Get-FileHash $New).Hash.ToLower(); $x.size = (Get-Item $New).Length; [IO.File]::WriteAllText("$W\new.json", ($j | ConvertTo-Json -Depth 6), $U8)
Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "`n127.0.0.1 siem.test"
[IO.File]::WriteAllText("$W\Caddyfile", "{`n skip_install_trust`n auto_https disable_redirects`n}`nsiem.test {`n tls internal`n handle_path /dl/* {`n  root * `"$($W -replace '\\','/')/dl`"`n  file_server`n }`n handle {`n  reverse_proxy 127.0.0.1:5200`n }`n}`n")
Invoke-WebRequest -UseBasicParsing 'https://github.com/caddyserver/caddy/releases/download/v2.10.2/caddy_2.10.2_windows_amd64.zip' -OutFile "$W\caddy.zip"; Expand-Archive "$W\caddy.zip" "$W\caddy" -Force
Start-Process "$W\caddy\caddy.exe" -ArgumentList "run --config `"$W\Caddyfile`" --adapter caddyfile" -RedirectStandardError "$W\caddy.log" -WindowStyle Hidden
$env:ASPNETCORE_ENVIRONMENT = 'Production'; $env:ASPNETCORE_URLS = 'http://127.0.0.1:5200'; $env:Siem__PublicBaseUrl = 'https://siem.test'; $env:Siem__StorageDirectory = "$W\data"; $env:Siem__NtpCheckEnabled = 'false'
$B = 'http://127.0.0.1:5200'; $script:N = 0
function Serve($Dir, $Manifest) { $env:Siem__Agent__ReleaseManifestPath = $Manifest; $script:N++; $script:Srv = Start-Process dotnet -ArgumentList 'Tum.Siem.Server.dll' -WorkingDirectory $Dir -RedirectStandardOutput "$W\server$N.log" -RedirectStandardError "$W\server$N.err" -WindowStyle Hidden -PassThru
  foreach ($i in 1..120) { try { Invoke-RestMethod $B/health | Out-Null; break } catch { Start-Sleep 1 } }; $T = (Invoke-RestMethod "$B/api/auth/login" -Method Post -ContentType application/json -Body (@{ username = 'admin'; password = $env:TUM_ADMIN_PASSWORD } | ConvertTo-Json)).token; $script:H = @{ Authorization = "Bearer $T" } }
function StopServer { Stop-Process -Id $Srv.Id -Force; $Srv.WaitForExit() }
function Native($block) { $e = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & $block 2>&1 | ForEach-Object { "$_" } | Out-String } finally { $ErrorActionPreference = $e } }
function Installer { $r = Invoke-RestMethod "$B/api/agents/enroll" -Method Post -Headers $H -ContentType application/json -Body '{"hostname":"windows-test","osPlatform":"windows"}'; [IO.File]::WriteAllText("$W\install.ps1", $r.windowsInstallCommand); Native { '' | powershell -NoProfile -ExecutionPolicy Bypass -File "$W\install.ps1" } }
function Ledger($Mark) { $c = @{}; $n = 0; foreach ($f in Get-ChildItem "$W\data" -Recurse -Filter 'tumlog_*.jsonl') { $s = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite'); $r = New-Object IO.StreamReader $s; while ($null -ne ($l = $r.ReadLine())) { if ($l -match "$Mark-(\d+)\b") { $c[$Matches[1]] = 1; $n++ } }; $r.Close() }; "$($c.Count) $n" }
function Settled($Mark) { foreach ($i in 1..40) { $g = Ledger $Mark; if ($g -eq '20 20') { break }; Start-Sleep 2 }; Write-Host "     ${Mark}: wanted 20 once each, ledger has (different, all) $g"; $g -eq '20 20' }
function Say($Mark) { foreach ($i in 1..20) { [Diagnostics.EventLog]::WriteEntry('AlakTest', "$Mark-$i", 'Warning', 7) } }
$O = @{ Dir = 'C:\Program Files\TumSiemAgent'; Exe = 'C:\Program Files\TumSiemAgent\Tum.Siem.Agent.exe'; Data = 'C:\ProgramData\TumSiemAgent'; Task = 'TumSiemAgent'; Proc = 'Tum.Siem.Agent' }
$A = @{ Dir = 'C:\Program Files\AlakAgent'; Exe = 'C:\Program Files\AlakAgent\alak-agent.exe'; Data = 'C:\ProgramData\AlakAgent'; Task = 'AlakAgent'; Proc = 'alak-agent' }
function Only($Is, $Not) { $r = @(Get-Process $Is.Proc -ErrorAction SilentlyContinue | Where-Object Path -eq $Is.Exe); $t = Get-ScheduledTask $Is.Task -ErrorAction SilentlyContinue
  $left = @($Not.Dir, $Not.Data, "$($A.Exe).old", "$($A.Exe).new" | Where-Object { Test-Path $_ }); $other = Get-ScheduledTask $Not.Task -ErrorAction SilentlyContinue
  $good = $r.Count -eq 1 -and $t -and $t.State -ne 'Disabled' -and -not $left -and -not $other -and -not (Get-Process $Not.Proc -ErrorAction SilentlyContinue); if (-not $good) { Write-Host "     running $($r.Count), task $($t.State), left: $left, other task: $($other.TaskName)" }; $good }
function Cfg($P) { Get-Content "$($P.Data)\appsettings.json" -Raw | ConvertFrom-Json }
function State { Get-ChildItem $O.Data, $O.Dir -Recurse -File | Where-Object FullName -notmatch 'cursors|last-contact' | ForEach-Object { "$($_.FullName) $((Get-FileHash $_.FullName).Hash) $((Get-Acl $_.FullName).Sddl)" }; (Get-Acl $O.Data).Sddl }
New-EventLog -LogName Application -Source AlakTest
Serve $env:OLDSERVER "$W\old.json"
foreach ($i in 1..30) { if (Test-Path "$env:APPDATA\Caddy\pki\authorities\local\root.crt") { break }; try { Invoke-WebRequest -UseBasicParsing https://siem.test/health | Out-Null } catch { }; Start-Sleep 1 }
Import-Certificate "$env:APPDATA\Caddy\pki\authorities\local\root.crt" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
foreach ($i in 1..60) { curl.exe -fsS --ssl-no-revoke https://siem.test/health | Out-Null; if ($LASTEXITCODE -eq 0) { break }; Start-Sleep 1 }
$env:TUM_AGENT_PROCESS_LOG = 'windows'; Installer | Write-Host; $env:TUM_AGENT_PROCESS_LOG = ''
Check 'process-log values from before are kept in a file' (Test-Path "$($O.Data)\process-log.previous")
Get-ScheduledTask $O.Task | Disable-ScheduledTask | Out-Null; Stop-ScheduledTask $O.Task; Get-Process $O.Proc -ErrorAction SilentlyContinue | Stop-Process -Force
$c = Cfg $O; foreach ($p in @{ logFiles = @('C:\logs\own.log'); flushIntervalSeconds = 2; cursorStateDirectory = 'C:\ProgramData\TumSiemAgent\cursors' }.GetEnumerator()) { $c | Add-Member $p.Key $p.Value -Force }; [IO.File]::WriteAllText("$($O.Data)\appsettings.json", ($c | ConvertTo-Json -Depth 6), $U8)
Enable-ScheduledTask $O.Task | Out-Null; Start-ScheduledTask $O.Task; Start-Sleep 15; $Id = "$($c.agentId)/$($c.agentToken)"
Say first; Check 'the 2.2.0 agent works with the 2.2.0 server' (Settled first)
Write-Host '== the server is updated first'
StopServer; Serve $env:NEWSERVER "$W\new.json"; Say second; Check 'the 2.2.0 agent works with the new server' (Settled second); $before = State
Write-Host '== an update while the server cannot be reached goes back'
StopServer; $t0 = Get-Date; Native { & $New --upgrade } | Write-Host; Check "the failed update reports an error, after $([int]((Get-Date) - $t0).TotalSeconds) s" ($LASTEXITCODE -eq 1)
Start-Sleep 5; Check 'the old agent runs, and only that' (Only $O $A); $d = Compare-Object $before (State); $d | Out-String | Write-Host; Check 'its files and their permissions are as before' (-not $d)
Serve $env:NEWSERVER "$W\new.json"; Say third; Check 'the old agent reports again' (Settled third)
# Keep this installation for the last part.
Stop-ScheduledTask $O.Task; Disable-ScheduledTask $O.Task | Out-Null; Get-Process $O.Proc -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 2
Export-ScheduledTask $O.Task | Set-Content "$W\bak\task.xml" -Encoding Unicode; robocopy $O.Dir "$W\bak\bin" /E /COPYALL | Out-Null; robocopy $O.Data "$W\bak\data" /E /COPYALL | Out-Null; Enable-ScheduledTask $O.Task | Out-Null; Start-ScheduledTask $O.Task; Start-Sleep 10
Write-Host '== the update'
$t0 = Get-Date; Say during; Native { & $New --upgrade } | Write-Host; Check "the update works, after $([int]((Get-Date) - $t0).TotalSeconds) s" ($LASTEXITCODE -eq 0)
Check 'the new agent runs, and only that' (Only $A $O); $c = Cfg $A; Check 'the same identity' ("$($c.agentId)/$($c.agentToken)" -eq $Id)
Check 'own settings are kept, with the new folder' ($c.logFiles[0] -eq 'C:\logs\own.log' -and $c.cursorStateDirectory -eq 'C:\ProgramData\AlakAgent\cursors')
$acl = (Get-Acl "$($A.Data)\appsettings.json").Access | ForEach-Object { $_.IdentityReference.Value }; Write-Host "     settings can be read by: $($acl -join ', ')"; Check 'the settings are for administrators only' (-not ($acl | Where-Object { $_ -notmatch 'SYSTEM|Administrators' }))
Check 'the earlier process-log values moved along' (Test-Path "$($A.Data)\process-log.previous")
Check 'what was logged during the update arrives once' (Settled during); Say fourth; Check 'the new agent reports' (Settled fourth); Native { & $A.Exe --status } | Write-Host
Write-Host '== 3.x over 3.x'
$t0 = Get-Date; Native { & $New --upgrade } | Write-Host; Check "again, after $([int]((Get-Date) - $t0).TotalSeconds) s" ($LASTEXITCODE -eq 0); Check 'one agent runs' (Only $A $O); Say fifth; Check 'it reports' (Settled fifth)
Get-Process $A.Proc | Stop-Process -Force; $up = $false; foreach ($i in 1..30) { Start-Sleep 5; if (Get-Process $A.Proc -ErrorAction SilentlyContinue) { $up = $true; break } }; Check "it comes back by itself when it is killed, after about $($i * 5) s" $up
Copy-Item $A.Exe "$W\u.exe"; Native { & "$W\u.exe" --uninstall } | Write-Host; Start-Sleep 3; Check 'uninstall leaves nothing' (-not (Test-Path $A.Dir) -and -not (Test-Path $A.Data) -and -not (Get-ScheduledTask $A.Task -ErrorAction SilentlyContinue))
Check 'and turns the process log off again' ((auditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /r | Out-String) -notmatch 'Success')
Write-Host '== the installer of the console on a computer with 2.2.0'
robocopy "$W\bak\bin" $O.Dir /E /COPYALL | Out-Null; robocopy "$W\bak\data" $O.Data /E /COPYALL | Out-Null; Register-ScheduledTask $O.Task -Xml (Get-Content "$W\bak\task.xml" -Raw) -User SYSTEM | Out-Null; Enable-ScheduledTask $O.Task | Out-Null; Start-ScheduledTask $O.Task; Start-Sleep 8; Check '2.2.0 is back for this test' (Only $O $A)
Installer | Write-Host; Start-Sleep 5; Check 'the new agent runs, and only that' (Only $A $O); $c = Cfg $A; Check 'with a new identity' ("$($c.agentId)/$($c.agentToken)" -ne $Id); Check 'own settings are kept' ($c.logFiles -contains 'C:\logs\own.log')
Say sixth; Check 'it reports' (Settled sixth)
if ($script:Failed) { Get-Content "$W\server$N.err" -Tail 20; exit 1 }; Write-Host 'ALL OK: agent update on Windows'; exit 0
