# Throwaway: the task is started again and again (about every 0.2 s, far more often than a trigger every minute) while the agent is updated and uninstalled.
$t = Get-Content "$PSScriptRoot\..\win\agent.ps1" -Raw; Invoke-Expression $t.Substring(0, $t.IndexOf('New-Item -ItemType Directory -Force C:\watched'))
$ErrorActionPreference = 'Continue'
$Good = (Get-FileHash "$A\tum-siem-agent-2.1.2-win-x64.exe").Hash; $Name = $Task.TaskName; if (-not $Name) { $Name = 'TumSiemAgent' }
function Agents { @(Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue).Count }
function Install($I) { $N = Invoke-RestMethod "$B/api/agents/enroll" -Method Post -Headers $H -ContentType application/json -Body '{"hostname":"windows-test","osPlatform":"windows"}'; [IO.File]::WriteAllText("$W\r$I.ps1", $N.windowsInstallCommand); $out = powershell -NoProfile -ExecutionPolicy Bypass -File "$W\r$I.ps1" 2>&1 | Out-String; $script:X = $LASTEXITCODE; $script:Id = $N.agent.agentId; $script:Out = $out }
$Knock = Start-Job { param($n) $c = 0; while ($true) { schtasks /Run /TN $n *> $null; if ($LASTEXITCODE -eq 0) { $c++ }; if ($c % 25 -eq 0) { $c }; Start-Sleep -Milliseconds 150 } } -ArgumentList $Name
foreach ($i in 1..4) {
    $old = (Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue | Select-Object -First 1).Id; $s = [Diagnostics.Stopwatch]::StartNew(); Install "u$i"; $took = [int]$s.Elapsed.TotalSeconds; Start-Sleep 4
    $cfgId = (Get-Content $Cfg -Raw | ConvertFrom-Json).agentId; $run = Agents; $same = (Get-FileHash $Exe).Hash -eq $Good; $new = (Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue | Select-Object -First 1).Id
    Check "update $i while the task is being started ($took s, exit $X, agents $run, process $old -> $new)" ($X -eq 0 -and $run -eq 1 -and $same -and $cfgId -eq $Id -and $new -ne $old); if ($X -ne 0) { Write-Host $Out.Substring(0, [Math]::Min(900, $Out.Length)) }
}
foreach ($i in 1..4) {
    $o = & $Exe --uninstall 2>&1 | Out-String; $x = $LASTEXITCODE; Start-Sleep 3
    $left = @(); if (Get-ScheduledTask $Name -ErrorAction SilentlyContinue) { $left += 'task' }; if (Test-Path $Cfg) { $left += 'settings' }; if (Agents) { $left += 'process' }; if (Test-Path $Exe) { $left += 'program (it is the one that runs --uninstall)' }
    Check "uninstall $i while the task is being started (exit $x, left: $($left -join ', '))" ($o -notmatch "WARN" -and -not ($left | Where-Object { $_ -notlike 'program*' })); if ($x -ne 0) { Write-Host $o }
    Install "n$i"; Check "installed again $i (exit $X, agents $(Start-Sleep 4; Agents))" ($X -eq 0 -and (Agents) -eq 1)
}
Write-Host "     the task was started this often: $(Receive-Job $Knock | Select-Object -Last 1)"; Stop-Job $Knock
Get-ScheduledTask $Name | ForEach-Object { Write-Host "     triggers: $(($_.Triggers | ForEach-Object { "$($_.CimClass.CimClassName) $($_.Repetition.Interval)" }) -join ', '), a second start is: $($_.Settings.MultipleInstances)" }
if ($script:Failed) { exit 1 }; Write-Host 'ALL OK: update and uninstall under knocking'; exit 0
