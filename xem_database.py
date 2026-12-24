"""Xem nhanh toàn bộ tài khoản người dùng và lịch sử quay/chụp GPS trong plastconnect.db.
Chạy:  python3 xem_database.py
"""
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "plastconnect.db"

if not DB_PATH.exists():
    print(f"Chưa thấy file database: {DB_PATH}")
    print("Hãy chạy `bash chay.sh` (hoặc `chay.bat`) trước để tự tạo database.")
    raise SystemExit(0)

conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
cur = conn.cursor()

print(f"=== DATABASE: {DB_PATH} ===\n")

tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")}

if "users" in tables:
    users = cur.execute(
        "SELECT id, email, name, phone, role, is_verified, is_active, created_at FROM users ORDER BY created_at DESC"
    ).fetchall()
    print(f"[1] TÀI KHOẢN NGƯỜI DÙNG ({len(users)} tài khoản):")
    if not users:
        print("  (Chưa có tài khoản nào)")
    for u in users:
        vt = "Đã xác thực" if u["is_verified"] else "Chưa xác thực"
        st = "Hoạt động" if u["is_active"] else "Đã khóa"
        print(f"  - {u['email']} | {u['name']} | Vai trò: {u['role']} | SĐT: {u['phone'] or '-'} | {vt} | {st} | {u['created_at']}")
else:
    print("[1] Chưa có bảng users")

print()
if "qc_records" in tables:
    recs = cur.execute(
        "SELECT id, user_email, media_type, lat, lng, accuracy_m, address, duration_sec, captured_at FROM qc_records ORDER BY captured_at DESC LIMIT 30"
    ).fetchall()
    print(f"[2] LỊCH SỬ QUAY/CHỤP CAMERA & GPS ({len(recs)} bản ghi gần nhất):")
    if not recs:
        print("  (Chưa có bản ghi nào)")
    for r in recs:
        gps = f"{r['lat']:.6f}, {r['lng']:.6f} (±{r['accuracy_m']}m)" if r["lat"] is not None else "Không có GPS"
        print(f"  - #{r['id']} [{r['media_type'].upper()}] {r['user_email']} | {gps} | {r['address'] or '-'} | {r['captured_at']}")
else:
    print("[2] Chưa có bảng qc_records")

conn.close()
