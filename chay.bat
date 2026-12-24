@echo off
chcp 65001 >nul
cd /d "%~dp0"
REM === SUA SO DIEN THOAI CUA BAN O DONG DUOI (so nay se la quan tri vien) ===
set "ADMIN_PHONES=0900000000"
REM Chi dung de thu tren may ban. Khi chay that phai doi chuoi bi mat nay.
set "JWT_SECRET=dev-secret-chi-dung-tren-may-ban-doi-khi-chay-that"
set "OTP_DEV_MODE=1"

echo Dang cai thu vien (lan dau co the mat vai phut)...
python -m pip install -q -r requirements.txt
if errorlevel 1 (echo.& echo Khong cai duoc. Ban da cai Python va tick "Add Python to PATH" chua?& pause& exit /b 1)

echo.
echo Mo trinh duyet tai http://localhost:8000/app/  (bam Ctrl+C de dung)
start "" "http://localhost:8000/app/"
python -m uvicorn main:app --port 8000
pause
