@echo off
mkdir C:\t & cd /d C:\t
curl.exe -s -T C:\Windows\win.ini http://10.0.2.2:8099/started
tar.exe -xf %1\payload.tar
copy %1\*.ps1 C:\t\
set "TUM_ADMIN_PASSWORD=CiOnly-Admin-Passw0rd!"
set RUNNER_TEMP=C:\t& set AGENTDIR=C:\t\agent& set SERVER=C:\t\server& set ASK=keys& set WAIT_MIN=15& set QUICK=1
powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\proclog.ps1 > C:\t\agent.log 2>&1
echo exit %ERRORLEVEL%>> C:\t\agent.log
curl.exe -s -T C:\t\w\ask.txt http://10.0.2.2:8099/ask.txt
curl.exe -s -T C:\t\agent.log http://10.0.2.2:8099/agent.log
