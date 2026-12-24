import os, tempfile
os.environ.update(JWT_SECRET="test-secret-xyz", OTP_DEV_MODE="1", ADMIN_PHONES="0900000001",
                  DATABASE_URL="sqlite:///" + os.path.join(tempfile.mkdtemp(), "t.db"))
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
    Base.metadata.drop_all(engine); Base.metadata.create_all(engine)
    auth.DEV_MODE = True
    auth._ip_hits.clear()


def age_otps(phone):                     # bỏ qua thời gian chờ 60 giây giữa hai lần xin mã
    with SessionLocal() as db:
        for o in db.scalars(select(auth.OtpCode).where(auth.OtpCode.phone == phone)):
            o.created_at -= timedelta(minutes=2)
        db.commit()


def login(phone, role="FACTORY", name="Nguyễn Văn A", code=None):
    r = c.post("/auth/send-otp", json={"phone": phone}); assert r.status_code == 200, r.text
    return c.post("/auth/verify-otp", json={"phone": phone, "code": code or r.json()["demo_otp"], "role": role, "name": name})


def H(r): return {"Authorization": "Bearer " + r.json()["access_token"]}


def test_dang_ky_lan_dau_va_me():
    r = login("0908123456"); assert r.status_code == 200
    assert r.json()["user"]["role"] == "FACTORY"
    assert c.get("/me", headers=H(r)).json()["phone"] == "0908123456"


def test_chuan_hoa_so_dien_thoai():
    login("0908123456")
    age_otps("0908123456")
    assert login("+84 908 123 456").json()["user"]["phone"] == "0908123456"
    assert c.post("/auth/send-otp", json={"phone": "123"}).status_code == 422


def test_khong_tu_dang_ky_admin():
    assert login("0908123457", role="ADMIN").status_code == 403


def test_admin_phones_la_admin_du_gui_vai_tro_khac():
    assert login("0900000001", role="WORKSHOP").json()["user"]["role"] == "ADMIN"


def test_nguoi_cu_khong_doi_duoc_vai_tro_qua_client():
    login("0908123458", role="DEPOT"); age_otps("0908123458")
    assert login("0908123458", role="ADMIN").json()["user"]["role"] == "DEPOT"


def test_sai_ma_5_lan_thi_khoa_ma_do():
    c.post("/auth/send-otp", json={"phone": "0908123459"})
    for _ in range(5):
        assert c.post("/auth/verify-otp", json={"phone": "0908123459", "code": "000000", "role": "DEPOT", "name": "An"}).status_code == 400
    real = c.post("/auth/send-otp", json={"phone": "0908123459"})            # chưa đủ 60 giây
    assert real.status_code == 429
    with SessionLocal() as db:
        otp = db.scalars(select(auth.OtpCode)).first()
        assert otp.attempts == 5
    r = c.post("/auth/verify-otp", json={"phone": "0908123459", "code": "123456", "role": "DEPOT", "name": "An"})
    assert r.status_code == 429


def test_ma_het_han():
    r = c.post("/auth/send-otp", json={"phone": "0908123460"}); code = r.json()["demo_otp"]
    with SessionLocal() as db:
        o = db.scalars(select(auth.OtpCode)).first(); o.expires_at -= timedelta(minutes=10); db.commit()
    assert c.post("/auth/verify-otp", json={"phone": "0908123460", "code": code, "role": "DEPOT", "name": "An"}).status_code == 400


def test_ma_chi_dung_mot_lan():
    r = c.post("/auth/send-otp", json={"phone": "0908123461"}); code = r.json()["demo_otp"]
    body = {"phone": "0908123461", "code": code, "role": "DEPOT", "name": "An"}
    assert c.post("/auth/verify-otp", json=body).status_code == 200
    assert c.post("/auth/verify-otp", json=body).status_code == 400


def test_gui_lai_qua_nhanh_bi_chan_va_ma_cu_vo_hieu():
    first = c.post("/auth/send-otp", json={"phone": "0908123462"}).json()["demo_otp"]
    assert c.post("/auth/send-otp", json={"phone": "0908123462"}).status_code == 429
    age_otps("0908123462")
    c.post("/auth/send-otp", json={"phone": "0908123462"})
    r = c.post("/auth/verify-otp", json={"phone": "0908123462", "code": first, "role": "DEPOT", "name": "An"})
    assert r.status_code == 400


def test_khong_tra_ma_khi_tat_dev_mode():
    auth.DEV_MODE = False
    assert c.post("/auth/send-otp", json={"phone": "0908123463"}).status_code == 503
    auth.DEV_MODE = True
    # Lỗi gửi SMS không được lưu mã vào DB hay khóa cooldown 60 giây
    assert c.post("/auth/send-otp", json={"phone": "0908123463"}).status_code == 200


def test_ip_rate_limit():
    old_cap = auth.IP_HOURLY_CAP
    auth.IP_HOURLY_CAP = 2
    try:
        assert c.post("/auth/send-otp", json={"phone": "0908123470"}).status_code == 200
        assert c.post("/auth/send-otp", json={"phone": "0908123471"}).status_code == 200
        assert c.post("/auth/send-otp", json={"phone": "0908123472"}).status_code == 429
    finally:
        auth.IP_HOURLY_CAP = old_cap


def test_phan_quyen_theo_vai_tro():
    assert c.get("/factory-only").status_code == 401
    assert c.get("/factory-only", headers={"Authorization": "Bearer abc"}).status_code == 401
    assert c.get("/factory-only", headers=H(login("0908123464", role="WORKSHOP"))).status_code == 403
    assert c.get("/factory-only", headers=H(login("0908123465", role="FACTORY"))).status_code == 200


def test_admin_quan_ly_nguoi_dung():
    adm = H(login("0900000001"))
    w = login("0908123466", role="WORKSHOP")
    assert c.get("/admin/users", headers=H(w)).status_code == 403
    users = c.get("/admin/users", headers=adm).json(); assert len(users) == 2
    wid = w.json()["user"]["id"]
    r = c.patch(f"/admin/users/{wid}", headers=adm, json={"role": "FACTORY"}); assert r.json()["role"] == "FACTORY"
    assert c.get("/factory-only", headers=H(w)).status_code == 200           # đổi quyền có hiệu lực ngay
    assert c.patch(f"/admin/users/{wid}", headers=adm, json={"role": "KING"}).status_code == 422
    c.patch(f"/admin/users/{wid}", headers=adm, json={"is_active": False})
    assert c.get("/me", headers=H(w)).status_code == 401                      # khóa tài khoản có hiệu lực ngay


def test_admin_khong_tu_ha_quyen_minh():
    r = login("0900000001"); me_id = r.json()["user"]["id"]
    assert c.patch(f"/admin/users/{me_id}", headers=H(r), json={"role": "FACTORY"}).status_code == 400
    assert c.patch(f"/admin/users/{me_id}", headers=H(r), json={"is_active": False}).status_code == 400
