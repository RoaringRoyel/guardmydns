@echo off
cd /d "%~dp0"
py -m venv .venv || goto :error
.venv\Scripts\python -m pip install --upgrade pip
.venv\Scripts\pip install torch --index-url https://download.pytorch.org/whl/cu128 || goto :error
.venv\Scripts\pip install -r requirements-windows.txt -r requirements-train.txt || goto :error
echo.
echo Setup finished. Double-click DNSGuard.bat to start.
pause
exit /b 0
:error
echo.
echo Setup failed. Copy the messages above and send them for help.
pause
exit /b 1
