@echo off
title MineSecure - Change folders
cd /d "%~dp0"
echo Close any running MineSecure Agent window first, then press a key.
pause
set "D=%USERPROFILE%\Documents\MineSecure_Data"
del /q "%D%\changes.jsonl" "%D%\attacks.jsonl" "%D%\state.json" 2>nul
echo Old data cleared (your private key is kept). Choose the folders again.
python minesecure_agent.py --choose
pause
