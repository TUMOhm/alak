# Throwaway: the button in the console updates a real agent.
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; $script:Failed = 0
function Check($What, $Ok) { if ($Ok) { Write-Host "ok   $What" } else { Write-Host "FAIL $What"; $script:Failed = 1 } }
$Root = $env:ROOT; $W = Join-Path $env:RUNNER_TEMP 'w'; New-Item -ItemType Directory -Force $W | Out-Null
Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "`n127.0.0.1 siem.test"
[IO.File]::WriteAllText("$W\Caddyfile", "{`n skip_install_trust`n auto_https disable_redirects`n}`nsiem.test {`n tls internal`n handle_path /dl/* {`n  root * `"$($Root -replace '\\','/')/rel0`"`n  file_server`n }`n handle {`n  reverse_proxy 127.0.0.1:5200`n }`n}`n")
Invoke-WebRequest -UseBasicParsing 'https://github.com/caddyserver/caddy/releases/download/v2.10.2/caddy_2.10.2_windows_amd64.zip' -OutFile "$W\caddy.zip"; Expand-Archive "$W\caddy.zip" "$W\caddy" -Force
Start-Process "$W\caddy\caddy.exe" -ArgumentList "run --config `"$W\Caddyfile`" --adapter caddyfile" -RedirectStandardError "$W\caddy.log" -WindowStyle Hidden
$env:ASPNETCORE_ENVIRONMENT = 'Production'; $env:ASPNETCORE_URLS = 'http://127.0.0.1:5200'; $env:Siem__PublicBaseUrl = 'https://siem.test'; $env:Siem__StorageDirectory = "$W\data"; $env:Siem__NtpCheckEnabled = 'false'; $env:Siem__Agent__ReleaseManifestPath = "$Root\rel0\agent-manifest.json"
$B = 'http://127.0.0.1:5200'; $script:N = 0; $Exe = 'C:\Program Files\AlakAgent\alak-agent.exe'; $Data = 'C:\ProgramData\AlakAgent'
function Serve($Rel) { if ($script:Srv) { Stop-Process -Id $Srv.Id -Force; $Srv.WaitForExit() }; $env:Siem__AgentUpdateDirectory = "$Root\$Rel"; $script:N++; $script:Srv = Start-Process dotnet -ArgumentList 'Tum.Siem.Server.dll' -WorkingDirectory "$Root\server" -RedirectStandardOutput "$W\server$N.log" -RedirectStandardError "$W\server$N.err" -WindowStyle Hidden -PassThru
  foreach ($i in 1..120) { try { Invoke-RestMethod $B/health | Out-Null; break } catch { Start-Sleep 1 } }; $T = (Invoke-RestMethod "$B/api/auth/login" -Method Post -ContentType application/json -Body (@{ username = 'admin'; password = $env:TUM_ADMIN_PASSWORD } | ConvertTo-Json)).token; $script:H = @{ Authorization = "Bearer $T" } }
function Status { Invoke-RestMethod "$B/api/agents/update" -Headers $H }
function Start-Update { Invoke-RestMethod "$B/api/agents/update/start" -Method Post -Headers $H | Out-Null }
function WaitFor($Want, $Times) { foreach ($i in 1..$Times) { $a = @((Status).agents)[0]; $got = "$($a.version) $($a.state)"; if ($got -eq $Want) { break }; Start-Sleep 2 }; Write-Host "     wanted '$Want', the console says '$got'"; $got -eq $Want }
function One { $r = @(Get-Process alak-agent -ErrorAction SilentlyContinue | Where-Object Path -eq $Exe); $t = Get-ScheduledTask AlakAgent -ErrorAction SilentlyContinue; $r.Count -eq 1 -and $t -and $t.State -ne 'Disabled' -and -not (Test-Path "$Exe.old") -and -not (Test-Path "$Exe.new") }
function Id { $c = Get-Content "$Data\appsettings.json" -Raw | ConvertFrom-Json; "$($c.agentId)/$($c.agentToken)" }
Serve rel0
foreach ($i in 1..30) { if (Test-Path "$env:APPDATA\Caddy\pki\authorities\local\root.crt") { break }; try { Invoke-WebRequest -UseBasicParsing https://siem.test/health | Out-Null } catch { }; Start-Sleep 1 }
Import-Certificate "$env:APPDATA\Caddy\pki\authorities\local\root.crt" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
foreach ($i in 1..60) { curl.exe -fsS --ssl-no-revoke https://siem.test/health | Out-Null; if ($LASTEXITCODE -eq 0) { break }; Start-Sleep 1 }
$r = Invoke-RestMethod "$B/api/agents/enroll" -Method Post -Headers $H -ContentType application/json -Body '{"hostname":"windows-test","osPlatform":"windows"}'; [IO.File]::WriteAllText("$W\install.ps1", $r.windowsInstallCommand)
$ErrorActionPreference = 'Continue'; '' | powershell -NoProfile -ExecutionPolicy Bypass -File "$W\install.ps1" 2>&1 | ForEach-Object { "$_" } | Write-Host; $ErrorActionPreference = 'Stop'
Check '3.0.0 is installed and current' (WaitFor '3.0.0 current' 40); $Id = Id
Write-Host '== a good release'
Serve rel1; Check 'the console says that it is old' (WaitFor '3.0.0 outdated' 40); $t0 = Get-Date; Start-Update; Check 'one click updates it' (WaitFor '3.0.1 current' 90); Write-Host "     after $([int]((Get-Date) - $t0).TotalSeconds) s"
Check 'the program is the new one' ((& $Exe --status | Out-String) -match '3\.0\.1'); Check 'the same identity' ((Id) -eq $Id)
Start-Sleep 40; Check 'one agent runs, nothing is left' (One); Check 'the download and its task are removed' (-not (Test-Path "$Data\update") -and -not (Get-ScheduledTask AlakAgentUpdate -ErrorAction SilentlyContinue))
Write-Host '== a release that cannot reach the server'
Serve rel2; WaitFor '3.0.1 outdated' 40 | Out-Null; $t0 = Get-Date; Start-Update; Check 'it goes back and the console says so' (WaitFor '3.0.1 failed' 130); Write-Host "     after $([int]((Get-Date) - $t0).TotalSeconds) s"
$s = Status; Write-Host "     $($s.rollout.stoppedReason) | $(@($s.agents)[0].error)"; Start-Sleep 40; Check 'the earlier agent runs' (One); Check 'it does not try again, and its task is removed' (-not (Get-ScheduledTask AlakAgentUpdate -ErrorAction SilentlyContinue) -and -not (Test-Path "$Data\update\alak-agent.exe"))
Write-Host '== a release signed with another key, and one changed after signing'
foreach ($rel in 'rel3', 'rel4') { Serve $rel; WaitFor '3.0.1 outdated' 40 | Out-Null; Start-Update; Check "$rel is refused" (WaitFor '3.0.1 failed' 40); Write-Host "     $(@((Status).agents)[0].error)" }
Check 'the agent still runs' (One)
if ($script:Failed) { Get-Content "$W\server$N.err" -Tail 20; if (Test-Path "$Data\update\log") { Get-Content "$Data\update\log" }; exit 1 }; Write-Host 'ALL OK: console update on Windows'; exit 0
