# Throwaway: the parts of the Windows agent that win/agent.ps1 does not cover. Set-up and install are that script's own first part.
$t = Get-Content "$PSScriptRoot\..\win\agent.ps1" -Raw; Invoke-Expression $t.Substring(0, $t.IndexOf('New-Item -ItemType Directory -Force C:\watched'))
$ErrorActionPreference = 'Continue'
function Hits($Query) { (Invoke-RestMethod "$B/api/logs/query?query=$([Uri]::EscapeDataString($Query))" -Headers $H).totalMatched }
function Seen($Query, $Tries = 20) { foreach ($i in 1..$Tries) { if ((Hits $Query) -gt 0) { return $true }; Start-Sleep 2 }; $false }
function Alert($Pattern) { foreach ($i in 1..20) { $g = Invoke-RestMethod "$B/api/alerts/groups?limit=100" -Headers $H | ConvertTo-Json -Depth 8 -Compress; if ($g -match $Pattern) { return $true }; Start-Sleep 2 }; $false }
function Ledger($Mark) { $c = @{}; $n = 0; foreach ($f in Get-ChildItem "$W\data" -Recurse -Filter 'tumlog_*.jsonl') { $s = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite'); $r = New-Object IO.StreamReader $s; while ($null -ne ($l = $r.ReadLine())) { if ($l -match "$Mark-(\d+)\b") { $c[$Matches[1]] = 1; $n++ } }; $r.Close() }; "$($c.Count) $n" }
function Settled($Mark, $Want, $Tries = 30) { foreach ($i in 1..$Tries) { $g = Ledger $Mark; if ($g -eq "$Want $Want") { break }; Start-Sleep 3 }; Write-Host "     ${Mark}: wanted $Want once each, ledger has (different, all) $g"; $g -eq "$Want $Want" }
function Event($Text) { [Diagnostics.EventLog]::WriteEntry('AlakTest', $Text, 'Warning', 7) }
function Restart-Agent { Stop-ScheduledTask $Task.TaskName; Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1; Start-ScheduledTask $Task.TaskName; Start-Sleep 12 }
New-EventLog -LogName Application -Source AlakTest; Start-Sleep 3
Write-Host '== as installed, no setting touched'
Event 'app-1'; Check 'an entry in the Application log' (Seen 'app-1')
auditpol /set /subcategory:'{0CCE9235-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
net user alaktestuser "Zx9!$(Get-Random)aB" /add /y | Out-Null; Check 'a new Windows account' (Seen 'alaktestuser'); net user alaktestuser /delete | Out-Null
wevtutil cl Security; Start-Sleep 8; Check 'the Security log was cleared (event 1102)' (Seen '1102')
$Ip = (Get-NetIPConfiguration | Where-Object IPv4DefaultGateway | Select-Object -First 1).IPv4Address.IPAddress; net use "\\$Ip\IPC`$" /user:afterclear wrong 2>&1 | Out-Null; Check 'the Security log is still read after it was cleared' (Seen 'afterclear')
Event ('longevent ' + ('y' * 30000)); Event 'app-2'; Check 'the entry after a 30,000 character one' (Seen 'app-2')
Write-Host '== all sources switched on'
New-Item -ItemType Directory -Force C:\watched, C:\inetpub\wwwroot\uploads, C:\logs | Out-Null; Set-Content C:\logs\a.log 'old'
$c = Get-Content $Cfg -Raw | ConvertFrom-Json; foreach ($p in @{ fimPaths = @('C:\watched'); logFiles = @('C:\logs\a.log'); flushIntervalSeconds = 2; socketCollectorEnabled = $true; socketCollectorIntervalSeconds = 5; enablePostureCollector = $true }.GetEnumerator()) { $c | Add-Member $p.Key $p.Value -Force }
[IO.File]::WriteAllText($Cfg, ($c | ConvertTo-Json -Depth 6)); Restart-Agent
Set-Content C:\inetpub\wwwroot\uploads\shell.php '<?php /* test */'; Check 'a PHP file in a web upload folder, watched by default' (Seen 'shell.php'); $m = $false; foreach ($i in 1..20) { if ((Invoke-RestMethod "$B/api/mitre/techniques/T1505.003/hits" -Headers $H | ConvertTo-Json -Depth 6) -match 'PHP Script Written') { $m = $true; break }; Start-Sleep 2 }; Check 'the web shell rule matches it (a high rule alone sends no alert, by design)' $m
Set-Content C:\watched\f1.txt one; Check 'a new file' (Seen 'event:FIM.FILE_CREATED'); Start-Sleep 1; Add-Content C:\watched\f1.txt two; Check 'a changed file' (Seen 'event:FIM.FILE_MODIFIED')
Rename-Item C:\watched\f1.txt f2.txt; Check 'a renamed file' (Seen 'event:FIM.FILE_RENAMED'); Remove-Item C:\watched\f2.txt; Check 'a deleted file' (Seen 'event:FIM.FILE_DELETED')
$U = New-Object Text.UTF8Encoding $false; $Thai = -join [char[]](0x0E1A, 0x0E31, 0x0E19, 0x0E17, 0x0E36, 0x0E01)
[IO.File]::AppendAllText('C:\logs\a.log', "plain-1 $Thai`r`n", $U); Check 'a line in a log file' (Seen 'plain-1'); Check 'the Thai text is whole' ((Invoke-RestMethod "$B/api/logs/query?query=plain-1" -Headers $H | ConvertTo-Json -Depth 8) -match $Thai)
Move-Item C:\logs\a.log C:\logs\a.log.1; [IO.File]::WriteAllText('C:\logs\a.log', "rotated-1`r`n", $U); Check 'after the log file was rotated' (Seen 'rotated-1')
$L = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 8099); $L.Start(); $K = [Net.Sockets.TcpClient]::new($Ip, 8099); Check 'network connections' (Seen 'event:AGENT.SOCKET_CONNECTION'); $K.Close(); $L.Stop()
Check 'security settings of the system' (Seen 'event:AGENT.OS_POSTURE')
$AgentId = (Get-Content $Cfg -Raw | ConvertFrom-Json).agentId; $I = Invoke-RestMethod "$B/api/agents/$AgentId/inventory" -Headers $H; Write-Host "     packages $(@($I.packages).Count), ports $(@($I.listeningPorts).Count)"; Check 'installed programs and open ports' (@($I.packages).Count -gt 5 -and @($I.listeningPorts).Count -gt 0)
& $Exe --status; Check '--status' ($LASTEXITCODE -eq 0)
Write-Host '== the server is away for 60 seconds'
$S = (Get-NetTCPConnection -LocalPort 5200 -State Listen | Select-Object -First 1).OwningProcess; Stop-Process -Id $S -Force
foreach ($i in 1..150) { Event "away-$i" }; [IO.File]::AppendAllText('C:\logs\a.log', ((1..150 | ForEach-Object { "filegone-$_" }) -join "`r`n") + "`r`n", $U); Set-Content C:\watched\awayfile.txt x; Start-Sleep 60
Start-Process dotnet -ArgumentList 'Tum.Siem.Server.dll' -WorkingDirectory $env:SERVER -RedirectStandardOutput "$W\server2.log" -RedirectStandardError "$W\server2.err" -WindowStyle Hidden
foreach ($i in 1..60) { try { Invoke-RestMethod http://127.0.0.1:5200/health | Out-Null; break } catch { Start-Sleep 1 } }
$T = (Invoke-RestMethod "$B/api/auth/login" -Method Post -ContentType application/json -Body (@{ username = 'admin'; password = $env:TUM_ADMIN_PASSWORD } | ConvertTo-Json)).token; $H = @{ Authorization = "Bearer $T" }
Check '150 Windows events arrive once each' (Settled 'away' 150); Check '150 log file lines arrive once each' (Settled 'filegone' 150); Check 'the changed file arrives' (Seen 'awayfile')
Write-Host '== the agent is stopped, things happen, it starts again (as in a reboot)'
Stop-ScheduledTask $Task.TaskName; Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue | Stop-Process -Force; foreach ($i in 1..20) { Event "stopped-$i" }; Start-Sleep 2; Start-ScheduledTask $Task.TaskName; Start-Sleep 12; Event 'back-1'
Check 'new events after the start' (Seen 'back-1'); Check 'Windows events from the time it was stopped' (Settled 'stopped' 20 4)
Write-Host '== the same with cursorStateDirectory set, as the guide says'
$c = Get-Content $Cfg -Raw | ConvertFrom-Json; $c | Add-Member cursorStateDirectory 'C:\ProgramData\TumSiemAgent\cursors' -Force; [IO.File]::WriteAllText($Cfg, ($c | ConvertTo-Json -Depth 6)); Restart-Agent
Event 'cwarm-1'; Check 'it runs with the setting' (Seen 'cwarm-1'); Start-Sleep 5; Get-ChildItem C:\ProgramData\TumSiemAgent\cursors -ErrorAction SilentlyContinue | Out-Host
Stop-ScheduledTask $Task.TaskName; Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue | Stop-Process -Force; foreach ($i in 1..20) { Event "cstopped-$i" }; Start-Sleep 2; Start-ScheduledTask $Task.TaskName; Start-Sleep 12
Check 'with the setting: Windows events from the time it was stopped' (Settled 'cstopped' 20 8); Check 'with the setting: nothing sent before is sent again' (Settled 'cwarm' 1 2)
Write-Host '== the agent is killed'
Get-Process Tum.Siem.Agent | Stop-Process -Force; $up = $false; foreach ($i in 1..40) { Start-Sleep 5; if (Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue) { $up = $true; break } }; Write-Host "     back after about $($i * 5) s: $up"; Check 'it comes back by itself' $up
function TaskState { $q = Get-ScheduledTask $Task.TaskName; $n = $q | Get-ScheduledTaskInfo; Write-Host ("     task {0}, last result 0x{1:X}, restart count {2}, interval '{3}', triggers: {4}" -f $q.State, $n.LastTaskResult, $q.Settings.RestartCount, $q.Settings.RestartInterval, (($q.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ',')) }
function Back($Name) { Start-ScheduledTask $Task.TaskName; Start-Sleep 5; Get-Process Tum.Siem.Agent | Stop-Process -Force; $up = $false; foreach ($i in 1..40) { Start-Sleep 5; if (Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue) { $up = $true; break } }; Write-Host "     TRIED ${Name}: back after about $($i * 5) s: $up"; TaskState }
TaskState
Write-Host '== two possible fixes, tried on this task only'
$q = Get-ScheduledTask $Task.TaskName; $q.Settings.RestartCount = 999; $q.Settings.RestartInterval = 'PT1M'; $q | Set-ScheduledTask | Out-Null; Back 'restart on failure, every minute'
$q = Get-ScheduledTask $Task.TaskName; $q.Settings.RestartCount = 0; $q.Settings.RestartInterval = $null; $q.Triggers = @($q.Triggers) + (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)); $q | Set-ScheduledTask | Out-Null; Back 'a second trigger every minute'
Start-Sleep 130; Write-Host "     agents running after two more triggers: $(@(Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue).Count)"
$P = Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue; if ($P) { Write-Host "agent memory: $([int]($P.WorkingSet64 / 1MB)) MB, CPU: $([Math]::Round($P.CPU, 1)) s" }
& $Exe --uninstall; Start-Sleep 3; Check 'uninstall removes the task and the settings' (-not (Get-ScheduledTask $Task.TaskName -ErrorAction SilentlyContinue) -and -not (Test-Path $Cfg))
if ($script:Failed) { exit 1 }; Write-Host 'ALL OK: Windows agent, the rest'; exit 0
