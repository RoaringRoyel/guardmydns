@echo off
cd /d "%~dp0"
set "PY=.venv\Scripts\pythonw.exe"
if not exist "%PY%" set "PY=.venv-train\Scripts\pythonw.exe"
if not exist "%PY%" (
  echo Run setup.bat first.
  pause
  exit /b 1
)
start "" "%PY%" gui\app.py
