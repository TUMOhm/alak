# Throwaway: PR 475, the task looks every minute whether the agent runs. PART is back, update or wizard.
$t = Get-Content "$PSScriptRoot\..\win\agent.ps1" -Raw; Invoke-Expression $t.Substring(0, $t.IndexOf('New-Item -ItemType Directory -Force C:\watched'))
$ErrorActionPreference = 'Continue'; $Name = 'TumSiemAgent'
function Agents { @(Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue) }
function Enroll { Invoke-RestMethod "$B/api/agents/enroll" -Method Post -Headers $H -ContentType application/json -Body '{"hostname":"windows-test","osPlatform":"windows"}' }
function Run($Text, $File) { [IO.File]::WriteAllText("$W\$File.ps1", $Text); $s = [Diagnostics.Stopwatch]::StartNew(); $script:Out = powershell -NoProfile -ExecutionPolicy Bypass -File "$W\$File.ps1" 2>&1 | Out-String; $script:X = $LASTEXITCODE; $script:Took = [int]$s.Elapsed.TotalSeconds }
function State { $q = Get-ScheduledTask $Name -ErrorAction SilentlyContinue; if (-not $q) { return 'no task' }; "$($q.State), triggers $(($q.Triggers | ForEach-Object { "$($_.CimClass.CimClassName) $($_.Repetition.Interval) $($_.Repetition.Duration)" }) -join ' + ')" }
function CfgId { (Get-Content $Cfg -Raw | ConvertFrom-Json).agentId }
function Back($What) { $old = (Agents | Select-Object -First 1).Id; if (-not $old) { Check "$What (there was no agent to kill, $(State))" $false; return }; Agents | Stop-Process -Force; $s = [Diagnostics.Stopwatch]::StartNew(); while ($s.Elapsed.TotalSeconds -lt 150 -and -not (Agents | Where-Object Id -ne $old)) { Start-Sleep -Milliseconds 500 }; $sec = [int]$s.Elapsed.TotalSeconds; Start-Sleep 5; $n = @(Agents | Where-Object Id -ne $old); Check "$What (after $sec s, process $old -> $($n.Id))" ($n.Count -eq 1 -and $n[0].Id -ne $old -and $sec -le 75) }
function NearMinute { Start-Sleep ((112 - (Get-Date).Second) % 60) } # start at :52, so that the minute comes in the middle
Write-Host "     $(State)"
switch ($env:PART) {
    'back' {
        foreach ($i in 1..3) { Back "killed $i, it comes back" }
        $id = (Agents).Id; Start-Sleep 130; Check 'two minutes later it is still one and the same process' ((Agents).Count -eq 1 -and (Agents).Id -eq $id)
        schtasks /End /TN $Name | Out-Null; Start-Sleep 70; Write-Host "     stopped by an administrator with schtasks /End: agents 70 s later $((Agents).Count)"
        $o = & $Exe --uninstall 2>&1 | Out-String; Write-Host $o
        $seen = 0; foreach ($i in 1..130) { if (Agents) { $seen++ }; Start-Sleep 1 }
        Check "uninstalled: gone for 130 s (seen $seen times, $(State), settings $(Test-Path $Cfg))" ($seen -eq 0 -and (State) -eq 'no task' -and -not (Test-Path $Cfg))
    }
    'update' {
        # The task of 2.1.1 has only the boot trigger; the update has to add the second one.
        Set-ScheduledTask $Name -Trigger (New-ScheduledTaskTrigger -AtStartup) | Out-Null; Write-Host "     as in 2.1.1: $(State)"
        foreach ($i in 1..3) { NearMinute; $old = (Agents).Id; $N = Enroll; Run $N.windowsInstallCommand "u$i"; Start-Sleep 4; $a = Agents; Check "update $i ($Took s, exit $X, process $old -> $($a.Id), $(State))" ($X -eq 0 -and $a.Count -eq 1 -and $a[0].Id -ne $old -and (CfgId) -eq $N.agent.agentId -and (State) -match 'Running.*PT1M'); if ($X) { Write-Host $Out } }
        Back 'killed after the update, it comes back'
        $before = CfgId; $hold = [IO.File]::Open($Exe, 'Open', 'Read', 'Read'); $N = Enroll; NearMinute; Run $N.windowsInstallCommand held; Start-Sleep 5; $a = Agents
        Check "file held: the update fails (exit $X, $Took s), the old agent runs, $(State)" ($X -ne 0 -and $a.Count -eq 1 -and (CfgId) -eq $before -and (State) -match 'Running'); $hold.Close()
        Back 'killed after the failed update, it comes back'
        # The server goes away after the script was fetched: the last check of the installer fails, with the settings already replaced.
        $N = Enroll; $url = [regex]::Match($N.windowsInstallCommand, 'https://siem\.test/api/agents/install\.ps1\?token=[^"'' ]+').Value; $script2 = Invoke-RestMethod $url
        $S = (Get-NetTCPConnection -LocalPort 5200 -State Listen | Select-Object -First 1).OwningProcess; Stop-Process -Id $S -Force
        Run $script2 late; Start-Sleep 5; Check "server away during the update: it fails (exit $X, $Took s), one agent runs, $(State)" ($X -ne 0 -and (Agents).Count -eq 1 -and (State) -match 'Running'); Write-Host "     $(($Out.Trim() -split "`n" | Select-Object -Last 8) -join "`n     ")"
        Start-Process dotnet -ArgumentList 'Tum.Siem.Server.dll' -WorkingDirectory $env:SERVER -RedirectStandardOutput "$W\server2.log" -RedirectStandardError "$W\server2.err" -WindowStyle Hidden
        foreach ($i in 1..60) { try { Invoke-RestMethod http://127.0.0.1:5200/health | Out-Null; break } catch { Start-Sleep 1 } }
        $T = (Invoke-RestMethod "$B/api/auth/login" -Method Post -ContentType application/json -Body (@{ username = 'admin'; password = $env:TUM_ADMIN_PASSWORD } | ConvertTo-Json)).token; $H = @{ Authorization = "Bearer $T" }
        $st = ''; foreach ($i in 1..60) { $st = ((Invoke-RestMethod "$B/api/agents" -Headers $H).agents | Where-Object agentId -eq (CfgId)).status; if ($st -eq 'active') { break }; Start-Sleep 2 }; Check "the server is back: the agent reports by itself (status $st after about $($i * 2) s, new identity in the settings: $((CfgId) -eq $N.agent.agentId))" ($st -eq 'active')
        Back 'killed after that, it comes back'
    }
    'wizard' {
        $N = Enroll; $steps = (Invoke-RestMethod "$B/api/agents/deploy-wizard?os=windows&serverUrl=https://siem.test" -Headers $H).steps | Where-Object stepNumber -ge 2
        foreach ($s in $steps) {
            Run ("`$ErrorActionPreference = 'Continue'`r`n" + $s.commandSnippet.Replace('<AGENT_ID>', $N.agent.agentId).Replace('<ENROLLMENT_TOKEN>', $N.enrollmentToken)) "step$($s.stepNumber)"
            Check "wizard step $($s.stepNumber) over the running agent: $($s.title) (exit $X, agents $((Agents).Count), $(State))" ($X -eq 0); if ($X) { Write-Host $Out }
            if ($s.stepNumber -eq 3) { Start-Sleep 75; Check "75 s after step 3 nothing uses the new token ($(State))" (-not (Agents)) }
        }
        Start-Sleep 5; Check "after the wizard one agent runs with the new identity ($(State))" ((Agents).Count -eq 1 -and (CfgId) -eq $N.agent.agentId -and (State) -match 'Running.*PT1M'); Back 'killed after the wizard, it comes back'
    }
}
if ($script:Failed) { exit 1 }; Write-Host "ALL OK: $env:PART"; exit 0
