@echo off
setlocal
cd /d "%~dp0"
if not exist "venv\Scripts\python.exe" (
  echo Virtual environment not found. Run setup.bat first.
  pause
  exit /b 1
)
call venv\Scripts\activate.bat
if "%APP_ENV%"=="" set APP_ENV=production
if "%APP_ACCESS_USERNAME%"=="" (
  echo Set APP_ACCESS_USERNAME and APP_ACCESS_PASSWORD before production startup.
  pause
  exit /b 1
)
if "%APP_ACCESS_PASSWORD%"=="" (
  echo Set APP_ACCESS_USERNAME and APP_ACCESS_PASSWORD before production startup.
  pause
  exit /b 1
)
waitress-serve --listen=127.0.0.1:5000 app:app
