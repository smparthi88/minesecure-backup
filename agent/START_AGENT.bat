@echo off
title MineSecure Research Agent
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python is not installed. Install Python 3.10+ from https://www.python.org/downloads/
  echo IMPORTANT: tick "Add python.exe to PATH" during install, then run this file again.
  pause
  exit /b
)
echo Installing required packages (first time only)...
python -m pip install --quiet --disable-pip-version-check numpy fastcdc
echo.
echo Starting agent. You can minimise this window. Close it to stop.
echo Data is saved in Documents\MineSecure_Data
echo.
python minesecure_agent.py
pause
