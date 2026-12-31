@echo off
rem Throwaway, in the Windows 10 machine: the same agent test as on Windows Server, then a restart.
mkdir C:\t & cd /d C:\t
curl.exe -s -T C:\Windows\win.ini http://10.0.2.2:8099/started
tar.exe -xf %1\payload.tar
copy %1\*.ps1 C:\t\
setx /m TUM_ADMIN_PASSWORD "CiOnly-Admin-Passw0rd!"
set "TUM_ADMIN_PASSWORD=CiOnly-Admin-Passw0rd!"
set RUNNER_TEMP=C:\t& set ASSETS=C:\t\assets& set MSI=C:\t\msi& set SERVER=C:\t\server
powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\agent.ps1 > C:\t\agent.log 2>&1
echo exit %ERRORLEVEL%>> C:\t\agent.log
curl.exe -s -T C:\t\agent.log http://10.0.2.2:8099/agent.log
curl.exe -s -T C:\t\w\server.log http://10.0.2.2:8099/server.log
powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\reboot.ps1 -Before > C:\t\before.log 2>&1
curl.exe -s -T C:\t\before.log http://10.0.2.2:8099/before.log
reg add HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce /v alak /d "cmd /c powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\reboot.ps1 > C:\t\after.log 2>&1 & curl.exe -s -T C:\t\after.log http://10.0.2.2:8099/after.log" /f
shutdown /r /t 3
