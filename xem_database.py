"""Xem nhanh toàn bộ tài khoản, hồ sơ GPS, ảnh/video QC, tin đăng và lô hàng trong plastconnect.db.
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
        "SELECT id, email, name, phone, role, tax_id, province, lat, lng, is_verified, is_active, created_at FROM users ORDER BY created_at DESC"
    ).fetchall()
    print(f"[1] TÀI KHOẢN NGƯỜI DÙNG ({len(users)} tài khoản):")
    if not users:
        print("  (Chưa có tài khoản nào)")
    for u in users:
        vt = "Đã xác thực" if u["is_verified"] else "Chưa xác thực"
        st = "Hoạt động" if u["is_active"] else "Đã khóa"
        gps = f"{u['lat']:.5f},{u['lng']:.5f}" if u["lat"] is not None else "-"
        print(f"  - {u['email']} | {u['name']} | {u['role']} | MST: {u['tax_id'] or '-'} | Tỉnh: {u['province'] or '-'} | GPS: {gps} | {vt} | {st}")
else:
    print("[1] Chưa có bảng users")

print()
if "qc_records" in tables:
    recs = cur.execute(
        "SELECT id, user_email, media_type, media_url, lat, lng, accuracy_m, address, captured_at FROM qc_records ORDER BY captured_at DESC LIMIT 30"
    ).fetchall()
    print(f"[2] LỊCH SỬ QUAY/CHỤP CAMERA & GPS ({len(recs)} bản ghi gần nhất):")
    if not recs:
        print("  (Chưa có bản ghi nào)")
    for r in recs:
        gps = f"{r['lat']:.6f}, {r['lng']:.6f} (±{r['accuracy_m']}m)" if r["lat"] is not None else "Không có GPS"
        print(f"  - #{r['id']} [{r['media_type'].upper()}] {r['user_email']} | {gps} | {r['media_url'] or '-'} | {r['address'] or '-'}")

print()
if "listings" in tables:
    lsts = cur.execute("SELECT id, user_email, listing_type, material, title, tons, price_vnd, created_at FROM listings ORDER BY created_at DESC LIMIT 30").fetchall()
    print(f"[3] TIN ĐĂNG NGUỒN HÀNG ({len(lsts)} tin):")
    if not lsts:
        print("  (Chưa có tin đăng nào)")
    for l in lsts:
        print(f"  - #{l['id']} [{l['listing_type'].upper()}] {l['user_email']} | {l['title']} ({l['tons']}t {l['material']} · {l['price_vnd']:,} đ/t)")

print()
if "batch_orders" in tables:
    bats = cur.execute("SELECT code, yard_name, material, tons, amount_vnd, status, created_at FROM batch_orders ORDER BY created_at DESC LIMIT 30").fetchall()
    print(f"[4] LÔ HÀNG GIAO DỊCH ({len(bats)} lô):")
    if not bats:
        print("  (Chưa có lô hàng nào)")
    for b in bats:
        print(f"  - {b['code']} | {b['yard_name']} | {b['tons']}t {b['material']} | {b['amount_vnd']:,} đ | {b['status']}")

conn.close()
