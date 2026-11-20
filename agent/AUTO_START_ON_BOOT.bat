@echo off
rem Adds the agent to Windows Startup so it runs every time you log in (minimised).
set "TARGET=%~dp0START_AGENT.bat"
set "LINK=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\MineSecure Agent.lnk"
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('%LINK%'); $s.TargetPath='%TARGET%'; $s.WorkingDirectory='%~dp0'; $s.WindowStyle=7; $s.Save()"
echo Done. The agent will start automatically (minimised) when you log in.
echo To stop auto-start, delete: "%LINK%"
pause
