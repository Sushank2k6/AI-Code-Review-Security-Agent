@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
  echo Python launcher not found. Install Python 3.11 from https://www.python.org/downloads/
  pause
  exit /b 1
)
py -3.11 -m venv venv
if errorlevel 1 goto :error
call venv\Scripts\activate.bat
python -m pip install --upgrade pip
if errorlevel 1 goto :error
pip install -r requirements.txt
if errorlevel 1 goto :error
echo.
echo Setup complete. Run run.bat to start the application.
pause
exit /b 0
:error
echo Setup failed. Check the error above and verify your internet connection.
pause
exit /b 1
