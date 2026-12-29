import os
import tempfile

os.environ.update(
    JWT_SECRET="test-secret-xyz-1234567890-abcdef",
    EMAIL_DEV_MODE="1",
    ADMIN_EMAILS="admin@plastconnect.vn",
    DATABASE_URL="sqlite:///" + os.path.join(tempfile.mkdtemp(), "t.db"),
)

from datetime import timedelta
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import auth
from db import Base, SessionLocal, engine
from main import app

c = TestClient(app)


@pytest.fixture(autouse=True)
def fresh():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    auth.DEV_MODE = True
    auth._ip_hits.clear()


def age_codes(email):
    with SessionLocal() as db:
        for o in db.scalars(select(auth.EmailCode).where(auth.EmailCode.email == email)):
            o.created_at -= timedelta(minutes=2)
        db.commit()


def register_and_verify(email, password="secret123", role="FACTORY", name="Nguyễn Văn A", phone="0908123456"):
    r = c.post("/auth/register", json={"email": email, "password": password, "role": role, "name": name, "phone": phone})
    assert r.status_code == 200, r.text
    return c.post("/auth/verify-email", json={"email": email, "code": r.json()["demo_code"]})


def H(r):
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def test_dang_ky_xac_thuc_email_va_dang_nhap():
    r = register_and_verify("factory@test.vn", password="pass1234")
    assert r.status_code == 200
    assert r.json()["user"]["role"] == "FACTORY"
    assert r.json()["user"]["is_verified"] is True
    assert c.get("/me", headers=H(r)).json()["email"] == "factory@test.vn"

    # Đăng nhập bằng email + mật khẩu
    lg = c.post("/auth/login", json={"email": "factory@test.vn", "password": "pass1234"})
    assert lg.status_code == 200
    assert lg.json()["user"]["email"] == "factory@test.vn"

    # Sai mật khẩu
    assert c.post("/auth/login", json={"email": "factory@test.vn", "password": "wrong"}).status_code == 401


def test_chua_xac_thuc_email_khong_dang_nhap_duoc():
    r = c.post("/auth/register", json={"email": "u1@test.vn", "password": "pass1234", "role": "DEPOT", "name": "Vựa A"})
    assert r.status_code == 200
    assert c.post("/auth/login", json={"email": "u1@test.vn", "password": "pass1234"}).status_code == 403


def test_chuan_hoa_email_va_validate():
    assert c.post("/auth/register", json={"email": "bad-email", "password": "pass1234", "role": "DEPOT", "name": "Vựa A"}).status_code == 422
    assert c.post("/auth/register", json={"email": "u2@test.vn", "password": "123", "role": "DEPOT", "name": "Vựa A"}).status_code == 422
    r = register_and_verify("  U2@Test.VN ")
    assert r.json()["user"]["email"] == "u2@test.vn"


def test_khong_tu_dang_ky_admin_va_admin_emails():
    assert c.post("/auth/register", json={"email": "hacker@test.vn", "password": "pass1234", "role": "ADMIN", "name": "Hacker"}).status_code == 403
    adm = register_and_verify("admin@plastconnect.vn", role="WORKSHOP", name="Admin")
    assert adm.json()["user"]["role"] == "ADMIN"


def test_sai_ma_5_lan_va_ma_het_han():
    r = c.post("/auth/register", json={"email": "u3@test.vn", "password": "pass1234", "role": "DEPOT", "name": "An"})
    code = r.json()["demo_code"]
    for _ in range(5):
        assert c.post("/auth/verify-email", json={"email": "u3@test.vn", "code": "000000"}).status_code == 400
    assert c.post("/auth/verify-email", json={"email": "u3@test.vn", "code": code}).status_code == 429

    # Quá hạn
    age_codes("u3@test.vn")
    r2 = c.post("/auth/resend-verification", json={"email": "u3@test.vn"})
    assert r2.status_code == 200
    with SessionLocal() as db:
        rec = db.scalars(select(auth.EmailCode).where(auth.EmailCode.email == "u3@test.vn").order_by(auth.EmailCode.id.desc())).first()
        rec.expires_at -= timedelta(minutes=20)
        db.commit()
    assert c.post("/auth/verify-email", json={"email": "u3@test.vn", "code": r2.json()["demo_code"]}).status_code == 400


def test_khong_tra_ma_khi_tat_dev_mode_va_rollback():
    auth.DEV_MODE = False
    assert c.post("/auth/register", json={"email": "smtp@test.vn", "password": "pass1234", "role": "DEPOT", "name": "An"}).status_code == 503
    auth.DEV_MODE = True
    assert c.post("/auth/register", json={"email": "smtp@test.vn", "password": "pass1234", "role": "DEPOT", "name": "An"}).status_code == 200


def test_ip_rate_limit():
    old_cap = auth.IP_HOURLY_CAP
    auth.IP_HOURLY_CAP = 2
    try:
        assert c.post("/auth/register", json={"email": "ip1@test.vn", "password": "pass1234", "role": "DEPOT", "name": "An"}).status_code == 200
        assert c.post("/auth/register", json={"email": "ip2@test.vn", "password": "pass1234", "role": "DEPOT", "name": "Bình"}).status_code == 200
        assert c.post("/auth/register", json={"email": "ip3@test.vn", "password": "pass1234", "role": "DEPOT", "name": "Cường"}).status_code == 429
    finally:
        auth.IP_HOURLY_CAP = old_cap


def test_phan_quyen_va_admin_quan_ly():
    adm = H(register_and_verify("admin@plastconnect.vn", name="Admin"))
    w = register_and_verify("w@test.vn", role="WORKSHOP", name="Xưởng W")
    assert c.get("/factory-only", headers=H(w)).status_code == 403
    assert c.get("/admin/users", headers=H(w)).status_code == 403
    users = c.get("/admin/users", headers=adm).json()
    assert len(users) == 2

    wid = w.json()["user"]["id"]
    r = c.patch(f"/admin/users/{wid}", headers=adm, json={"role": "FACTORY"})
    assert r.json()["role"] == "FACTORY"
    assert c.get("/factory-only", headers=H(w)).status_code == 200

    c.patch(f"/admin/users/{wid}", headers=adm, json={"is_active": False})
    assert c.get("/me", headers=H(w)).status_code == 401


def test_qc_records_va_co_lap_theo_tai_khoan():
    u1 = register_and_verify("cam1@test.vn", role="WORKSHOP", name="User 1")
    u2 = register_and_verify("cam2@test.vn", role="WORKSHOP", name="User 2")
    # Tài khoản mới tinh chưa có bản ghi quay/chụp nào
    assert c.get("/qc/records", headers=H(u1)).json() == []
    assert c.get("/qc/records", headers=H(u2)).json() == []

    # User 1 lưu 1 ảnh có GPS
    p = c.post(
        "/qc/records",
        headers=H(u1),
        json={
            "media_type": "photo",
            "batch_code": "LO-01",
            "lat": 21.028511,
            "lng": 105.804817,
            "accuracy_m": 12,
            "address": "Hà Nội, Việt Nam",
            "note": "Ảnh kiểm tra",
        },
    )
    assert p.status_code == 200
    assert len(c.get("/qc/records", headers=H(u1)).json()) == 1
    # User 2 đăng ký mới vẫn sạch trơn (không thấy dữ liệu User 1)
    assert c.get("/qc/records", headers=H(u2)).json() == []

    stats = c.get("/auth/stats").json()
    assert stats["total_users"] == 2
    assert stats["total_qc_records"] == 1


def test_quen_mat_khau_va_dat_lai():
    register_and_verify("reset@test.vn", password="oldpassword", role="WORKSHOP", name="User Reset")
    age_codes("reset@test.vn")
    assert c.post("/auth/forgot-password", json={"email": "khongtontai@test.vn"}).status_code == 404
    fp = c.post("/auth/forgot-password", json={"email": "reset@test.vn"})
    assert fp.status_code == 200
    code = fp.json()["demo_code"]

    # Sai mã -> 400
    assert c.post("/auth/reset-password", json={"email": "reset@test.vn", "code": "000000", "new_password": "newpassword"}).status_code == 400
    # Đúng mã -> đổi thành công
    rs = c.post("/auth/reset-password", json={"email": "reset@test.vn", "code": code, "new_password": "newpassword"})
    assert rs.status_code == 200
    assert rs.json()["access_token"]
    # Mật khẩu cũ không dùng được nữa, mật khẩu mới đăng nhập được
    assert c.post("/auth/login", json={"email": "reset@test.vn", "password": "oldpassword"}).status_code == 401
    assert c.post("/auth/login", json={"email": "reset@test.vn", "password": "newpassword"}).status_code == 200


def test_profile_patch_va_yards(tmp_path):
    w = register_and_verify("ws@test.vn", role="WORKSHOP", name="Xưởng Mới")
    d = register_and_verify("depot@test.vn", role="DEPOT", name="Vựa Thật 1")

    me_patch = c.patch(
        "/me",
        headers=H(d),
        json={
            "name": "Vựa Thật Đồng Nai",
            "phone": "0911222333",
            "phones": ["0911222333", "0988777666"],
            "tax_id": "3603888999",
            "province": "Đồng Nai",
            "address": "Biên Hòa, Đồng Nai",
            "lat": 10.95,
            "lng": 106.82,
        },
    )
    assert me_patch.status_code == 200, me_patch.text
    me = me_patch.json()
    assert me["name"] == "Vựa Thật Đồng Nai"
    assert me["tax_id"] == "3603888999"
    assert me["province"] == "Đồng Nai"
    assert me["lat"] == 10.95
    assert len(me["phones"]) == 2

    yards = c.get("/yards", headers=H(w)).json()
    assert any(y["name"] == "Vựa Thật Đồng Nai" and y["province"] == "Đồng Nai" for y in yards)


def test_qc_media_upload_va_serve(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "MEDIA_DIR", tmp_path)
    u = register_and_verify("media@test.vn", role="WORKSHOP", name="Camera User")

    import base64
    b64 = base64.b64encode(b"fake-jpeg-bytes").decode()
    up_json = c.post(
        "/qc/upload",
        headers=H(u),
        json={"data_url": f"data:image/jpeg;base64,{b64}", "ext": "jpg"},
    )
    assert up_json.status_code == 200, up_json.text
    media_url = up_json.json()["media_url"]
    assert media_url.startswith("/qc/media/")

    fetched = c.get(media_url)
    assert fetched.status_code == 200
    assert fetched.content == b"fake-jpeg-bytes"

    up_bin = c.post(
        "/qc/upload",
        headers={**H(u), "X-File-Ext": "webm", "Content-Type": "video/webm"},
        content=b"fake-webm-video",
    )
    assert up_bin.status_code == 200, up_bin.text
    vid_url = up_bin.json()["media_url"]
    assert c.get(vid_url).content == b"fake-webm-video"

    rec = c.post(
        "/qc/records",
        headers=H(u),
        json={"media_type": "photo", "media_url": media_url, "batch_code": "LO-99", "lat": 10.8, "lng": 106.7},
    )
    assert rec.status_code == 200
    assert rec.json()["media_url"] == media_url


def test_listings_va_batches_co_lap_tai_khoan():
    u1 = register_and_verify("biz1@test.vn", role="WORKSHOP", name="Xưởng 1")
    u2 = register_and_verify("biz2@test.vn", role="WORKSHOP", name="Xưởng 2")

    assert c.get("/listings?scope=mine", headers=H(u1)).json() == []
    assert c.get("/batches", headers=H(u1)).json() == []

    lst = c.post(
        "/listings",
        headers=H(u1),
        json={"type": "sell", "material": "PP", "title": "Bán 10 tấn PP", "tons": 10, "priceVnd": 13500000, "province": "Bình Dương"},
    )
    assert lst.status_code == 200, lst.text
    lid = lst.json()["id"]
    assert len(c.get("/listings?scope=mine", headers=H(u1)).json()) == 1
    assert c.get("/listings?scope=mine", headers=H(u2)).json() == []
    assert c.delete(f"/listings/{lid}", headers=H(u2)).status_code == 404
    assert c.delete(f"/listings/{lid}", headers=H(u1)).status_code == 200
    assert c.get("/listings?scope=mine", headers=H(u1)).json() == []

    bat = c.post(
        "/batches",
        headers=H(u1),
        json={"yardName": "Vựa Test", "material": "HDPE", "tons": 12, "amountVnd": 168000000},
    )
    assert bat.status_code == 200, bat.text
    bcode = bat.json()["id"]
    assert bat.json()["status"] == "pending"
    assert len(c.get("/batches", headers=H(u1)).json()) == 1
    assert c.get("/batches", headers=H(u2)).json() == []

    paid = c.patch(f"/batches/{bcode}", headers=H(u1), json={"status": "paid"})
    assert paid.status_code == 200
    assert paid.json()["status"] == "paid"


def test_finance_tt133_vietqr_doi_soat_va_excel():
    import io
    import zipfile

    u1 = register_and_verify("fin1@test.vn", role="WORKSHOP", name="Xưởng Tài Chính")
    u2 = register_and_verify("fin2@test.vn", role="WORKSHOP", name="Xưởng Sạch")

    # Tài khoản mới sạch hoàn toàn
    assert c.get("/api/v1/trust-reports/commitments", headers=H(u1)).json() == []
    assert c.get("/api/v1/trust-reports/commitments", headers=H(u2)).json() == []

    # 1. Tạo cam kết lô
    cm = c.post(
        "/api/v1/trust-reports/commitments",
        headers=H(u1),
        json={"lot_code": "LOT-PP-01", "material": "PP", "weight_kg": 10000, "unit_price_vnd": 14000},
    )
    assert cm.status_code == 200, cm.text
    assert cm.json()["total_amount_vnd"] == 140_000_000

    # 2. Điều chỉnh & Tính tách tiền 90% / 10%
    adj = c.post(
        "/api/v1/finance/reconciliation/adjustments",
        headers=H(u1),
        json={"lot_code": "LOT-PP-01", "reason": "Trừ ẩm", "delta_kg": 100, "delta_amount": 1_400_000},
    )
    assert adj.status_code == 200
    calc = c.post(
        "/api/v1/finance/settlement/calculate",
        headers=H(u1),
        json={"lot_code": "LOT-PP-01", "total_amount_vnd": 140_000_000, "advance_percent": 90},
    )
    assert calc.status_code == 200
    assert calc.json()["net_amount_vnd"] == 138_600_000
    assert calc.json()["advance_amount_vnd"] == 124_740_000

    # 3. Tạo VietQR, tải biên lai, xác nhận 2 chiều & webhook biến động số dư
    qr = c.post(
        "/api/v1/finance/payments/vietqr",
        headers=H(u1),
        json={"lot_code": "LOT-PP-01", "stage": "ADV", "amount_vnd": 124_740_000},
    )
    assert qr.status_code == 200
    assert "img.vietqr.io" in qr.json()["qr_url"]
    assert qr.json()["transfer_content"] == "PLASTCONNECT LOT-PP-01 ADV"
    assert qr.json()["platform_fee_vnd"] == round(124_740_000 * 0.015)
    pid = qr.json()["id"]

    rc = c.post(f"/api/v1/finance/payments/{pid}/receipt", headers=H(u1), json={"receipt_url": "/qc/media/receipt-demo.jpg"})
    assert rc.status_code == 200 and rc.json()["receipt_url"] == "/qc/media/receipt-demo.jpg"

    c1 = c.patch(f"/api/v1/finance/payments/{pid}/confirm", headers=H(u1), json={"side": "factory"})
    assert c1.status_code == 200 and c1.json()["factory_confirmed"] is True and c1.json()["status"] == "PENDING"
    c2 = c.patch(f"/api/v1/finance/payments/{pid}/confirm", headers=H(u1), json={"side": "workshop"})
    assert c2.status_code == 200 and c2.json()["workshop_confirmed"] is True and c2.json()["status"] == "PAID"

    # Webhook ngân hàng tự động đối khớp mã lô
    qr_fin = c.post(
        "/api/v1/finance/payments/vietqr",
        headers=H(u1),
        json={"lot_code": "LOT-PP-01", "stage": "FIN", "amount_vnd": 13_860_000},
    )
    assert qr_fin.status_code == 200
    wh = c.post(
        "/api/v1/finance/webhooks/bank",
        headers=H(u1),
        json={"content": "CK PLASTCONNECT LOT-PP-01 FIN", "amount_vnd": 13_860_000, "reference": "FT261229"},
    )
    assert wh.status_code == 200 and wh.json()["matched"] is True and wh.json()["payment"]["webhook_matched"] is True

    # 4. Bảng kê thu mua (tiền mặt cộng dồn >= 5tr bật non_cash_warning)
    s1 = c.post(
        "/api/v1/trust-reports/purchase-statements",
        headers=H(u1),
        json={"workshop_id": "WS-01", "month": "2026-12", "purchase_date": "2026-12-15", "seller_name": "Ông A", "weight_kg": 200, "total_amount": 3_000_000, "payment_method": "CASH"},
    )
    assert s1.status_code == 200 and s1.json()["non_cash_warning"] is False
    s2 = c.post(
        "/api/v1/trust-reports/purchase-statements",
        headers=H(u1),
        json={"workshop_id": "WS-01", "month": "2026-12", "purchase_date": "2026-12-15", "seller_name": "Ông A", "weight_kg": 200, "total_amount": 2_500_000, "payment_method": "CASH"},
    )
    assert s2.status_code == 200 and s2.json()["non_cash_warning"] is True

    # 5. Đối soát 4 cờ & Báo cáo tháng
    ev = c.post("/api/v1/finance/reconciliation/evaluate", headers=H(u1), json={"lot_code": "LOT-PP-01", "workshop_id": "WS-01"})
    assert ev.status_code == 200 and len(ev.json()["flags"]) == 4
    mr = c.get("/api/v1/trust-reports/reports/monthly?workshop_id=WS-01&month=2026-12", headers=H(u1)).json()
    assert mr["total_statements"] == 2 and mr["non_cash_warning_count"] == 1

    # 6. Xuất Excel .xlsx hợp lệ
    xls = c.get("/api/v1/trust-reports/exports/tt133-excel?workshop_id=WS-01&month=2026-12", headers=H(u1))
    assert xls.status_code == 200
    assert "spreadsheetml" in xls.headers["content-type"]
    with zipfile.ZipFile(io.BytesIO(xls.content)) as zf:
        assert "xl/worksheets/sheet1.xml" in zf.namelist()

    # 7. Hồ sơ tín nhiệm & Consent + cô lập user 2
    cp = c.patch("/api/v1/trust-reports/credit-profile/WS-01/consent", headers=H(u1), json={"consent_granted": True})
    assert cp.status_code == 200 and cp.json()["consent_granted"] is True
    assert c.get("/api/v1/trust-reports/commitments", headers=H(u2)).json() == []
    assert c.get("/api/v1/trust-reports/purchase-statements?workshop_id=WS-01&month=2026-12", headers=H(u2)).json() == []

    # 8. Kỳ gom & Nhà máy (/organizations/ & /collection-cycles/)
    org = c.post("/organizations/", headers=H(u1), json={"name": "Duc", "organization_type": "FACTORY"})
    assert org.status_code == 200
    fid = org.json()["id"]
    cyc = c.post(
        "/collection-cycles/quick-create",
        headers=H(u1),
        json={"factory_id": fid, "name": "Kỳ gom HDPE T12", "plastic_type": "HDPE", "required_quantity": 100, "unit_price": 14500000, "auto_open": True},
    )
    assert cyc.status_code == 200 and cyc.json()["status"] == "OPEN"
    assert len(c.get("/collection-cycles/?status=OPEN", headers=H(u1)).json()) == 1
    assert c.get("/collection-cycles/?status=OPEN", headers=H(u2)).json() == []


