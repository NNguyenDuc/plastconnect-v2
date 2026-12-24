#!/bin/bash
# Linux hoặc macOS. Chạy bằng:  bash chay.sh
# Đặt số điện thoại quản trị ngay khi chạy:  ADMIN_PHONES=0908xxxxxx bash chay.sh
cd "$(dirname "$0")" || exit 1
export ADMIN_PHONES="${ADMIN_PHONES:-0900000000}"
export JWT_SECRET="${JWT_SECRET:-dev-secret-chi-dung-tren-may-ban-doi-khi-chay-that}"
export OTP_DEV_MODE=1

if ! command -v python3 >/dev/null 2>&1; then
  echo "Chưa có python3. Ubuntu/Debian:  sudo apt install python3 python3-venv"; exit 1
fi
if [ ! -x .venv/bin/python ]; then
  echo "Đang tạo môi trường Python riêng (.venv)..."
  rm -rf .venv
  python3 -m venv .venv || { rm -rf .venv; echo; echo "Không tạo được .venv. Nếu lỗi nhắc đến venv hoặc ensurepip thì cài:  sudo apt install python3-venv  rồi chạy lại."; exit 1; }
fi
.venv/bin/python -m pip install -q -r requirements.txt || { echo "Không cài được thư viện. Kiểm tra kết nối mạng rồi chạy lại."; exit 1; }

echo "Mở trình duyệt tại http://localhost:8000/app/   (Ctrl+C để dừng)"
opener="$(command -v xdg-open || command -v open)"
[ -n "$opener" ] && ( sleep 3; "$opener" http://localhost:8000/app/ >/dev/null 2>&1 ) &
exec .venv/bin/python -m uvicorn main:app --port 8000
