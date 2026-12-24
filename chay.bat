@echo off
chcp 65001 >nul
cd /d "%~dp0"
REM === Dien Gmail va App Password vao day neu muon gui email that ===
REM set "SMTP_USER=email-cua-ban@gmail.com"
REM set "SMTP_PASS=mat-khau-ung-dung-16-ky-tu"
REM set "ADMIN_EMAILS=email-cua-ban@gmail.com"

set "JWT_SECRET=dev-secret-chi-dung-tren-may-ban-doi-khi-chay-that"
if defined SMTP_USER (
  if not defined EMAIL_DEV_MODE set "EMAIL_DEV_MODE=0"
) else (
  if not defined EMAIL_DEV_MODE set "EMAIL_DEV_MODE=1"
)

echo Dang cai thu vien (lan dau co the mat vai phut)...
python -m pip install -q -r requirements.txt
if errorlevel 1 (echo.& echo Khong cai duoc. Ban da cai Python va tick "Add Python to PATH" chua?& pause& exit /b 1)

echo.
echo Mo trinh duyet tai http://localhost:8000/app/  (bam Ctrl+C de dung)
start "" "http://localhost:8000/app/"
python -m uvicorn main:app --host 0.0.0.0 --port 8000
pause
