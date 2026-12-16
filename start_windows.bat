@echo off
REM One-click start for SecureExam on Windows. Double-click this file.
cd /d "%~dp0"
where py >nul 2>nul && (set PY=py -3) || (set PY=python)
if not exist venv (
  echo Setting up for the first time, please wait...
  %PY% -m venv venv || (echo Python 3.10+ is required: https://www.python.org/downloads/ & pause & exit /b 1)
  venv\Scripts\python -m pip install --quiet --upgrade pip
)
venv\Scripts\python -m pip install --quiet -r requirements.txt || (echo Could not install packages. & pause & exit /b 1)
start "" http://localhost:8000/admin
venv\Scripts\python run.py %*
pause
