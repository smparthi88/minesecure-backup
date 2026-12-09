@echo off
rem Stops the MineSecure agent and removes it from Windows Startup. Your collected data is kept.
set "LINK=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\MineSecure Agent.lnk"
if exist "%LINK%" (del "%LINK%" & echo Auto-start removed.) else (echo Auto-start was not set.)
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*minesecure_agent.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force; Write-Host 'Agent stopped (process' $_.ProcessId ')' }"
taskkill /FI "WINDOWTITLE eq MineSecure Research Agent*" >nul 2>nul
echo.
echo Done. The agent is stopped and will not start again at login.
echo Your data is still in Documents\MineSecure_Data (keep config.json private).
pause
