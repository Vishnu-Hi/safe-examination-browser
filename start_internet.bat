@echo off
REM Start SecureExam for INTERNET use behind HTTPS (Cloudflare Tunnel or Caddy).
REM The app listens only on this PC (localhost:8000); the tunnel/proxy publishes it.
cd /d "%~dp0"
where py >nul 2>nul && (set PY=py -3) || (set PY=python)
if not exist venv (
  echo Setting up for the first time, please wait...
  %PY% -m venv venv || (echo Python 3.10+ is required: https://www.python.org/downloads/ & pause & exit /b 1)
  venv\Scripts\python -m pip install --quiet --upgrade pip
)
venv\Scripts\python -m pip install --quiet -r requirements.txt || (echo Could not install packages. & pause & exit /b 1)
set SECUREEXAM_HTTPS=1
set SECUREEXAM_TRUST_PROXY=1
echo SecureExam is running for internet use. Keep this window open during exams.
venv\Scripts\python run.py %*
pause
