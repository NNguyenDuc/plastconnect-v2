"""Đăng ký và đăng nhập bằng OTP, phân quyền theo vai trò, quản trị người dùng.

Biến môi trường:
  JWT_SECRET     bắt buộc, chuỗi bí mật dài và ngẫu nhiên
  OTP_DEV_MODE   đặt 1 khi thử: trả mã OTP trong kết quả thay vì gửi SMS. KHÔNG bật trên môi trường thật
  ADMIN_PHONES   danh sách số điện thoại được làm quản trị viên, ngăn cách bằng dấu phẩy
"""
import hashlib
import hmac
import logging
import os
import re
import secrets
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
import time
from typing import Optional
import urllib.error
import urllib.request

import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import DateTime, Integer, String, Uuid, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from db import Base, get_db

log = logging.getLogger("auth")
SECRET = os.environ["JWT_SECRET"]
DEV_MODE = os.environ.get("OTP_DEV_MODE") == "1"
SMS_PROVIDER = os.environ.get("SMS_PROVIDER", "").strip().lower()
OTP_TTL, COOLDOWN, TOKEN_TTL = timedelta(minutes=5), timedelta(seconds=60), timedelta(hours=12)
MAX_ATTEMPTS, HOURLY_CAP = 5, 5
IP_HOURLY_CAP = int(os.environ.get("OTP_IP_HOURLY_CAP", "30"))
_ip_hits: dict[str, list[float]] = defaultdict(list)
ROLES = {"FACTORY", "WORKSHOP", "DEPOT", "ADMIN"}
SELF_REGISTER = ROLES - {"ADMIN"}          # quản trị viên không bao giờ tự đăng ký được


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def aware(dt: datetime) -> datetime:       # SQLite trả về giờ không kèm múi giờ
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def normalize_phone(raw: str) -> str:
    p = re.sub(r"[\s.\-()]", "", raw or "")
    if p.startswith("+84"):
        p = "0" + p[3:]
    elif p.startswith("84") and len(p) == 11:
        p = "0" + p[2:]
    if not re.fullmatch(r"0\d{9}", p):
        raise HTTPException(422, "Số điện thoại không hợp lệ")
    return p


def admin_phones() -> set:
    out = set()
    for x in os.environ.get("ADMIN_PHONES", "").split(","):
        if x.strip():
            out.add(normalize_phone(x))
    return out


# ---------------------------------------------------------------- Mô hình dữ liệu
class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    phone: Mapped[str] = mapped_column(String(15), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    role: Mapped[str] = mapped_column(String(16))
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, nullable=True)
    plan_type: Mapped[str] = mapped_column(String(16), default="FREE")
    is_active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class OtpCode(Base):
    __tablename__ = "otp_codes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    phone: Mapped[str] = mapped_column(String(15), index=True)
    code_hash: Mapped[str] = mapped_column(String(64))       # chỉ lưu bản băm, không lưu mã thô
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------- Dữ liệu vào ra
class SendOtpIn(BaseModel):
    phone: str


class VerifyOtpIn(BaseModel):
    phone: str
    code: str
    role: Optional[str] = None      # chỉ dùng khi đăng ký lần đầu
    name: Optional[str] = None


class AdminUserPatch(BaseModel):
    name: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None
    organization_id: Optional[uuid.UUID] = None


def user_out(u: User) -> dict:
    return {"id": str(u.id), "name": u.name, "phone": u.phone, "role": u.role, "plan_type": u.plan_type,
            "organization_id": str(u.organization_id) if u.organization_id else None, "is_active": u.is_active}


# ---------------------------------------------------------------- Bảo mật
def hash_code(phone: str, code: str) -> str:
    # HMAC có khóa bí mật: mã 6 số rất ngắn, băm trơn dễ bị dò ngược
    return hmac.new(SECRET.encode(), f"otp:{phone}:{code}".encode(), hashlib.sha256).hexdigest()


def check_ip_rate_limit(request: Request) -> None:
    if IP_HOURLY_CAP <= 0:
        return
    fwd = request.headers.get("x-forwarded-for", "")
    ip = fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "unknown")
    now_ts = time.time()
    cutoff = now_ts - 3600
    hits = [t for t in _ip_hits[ip] if t > cutoff]
    if len(hits) >= IP_HOURLY_CAP:
        _ip_hits[ip] = hits
        raise HTTPException(429, "Quá nhiều yêu cầu OTP từ địa chỉ mạng này, hãy thử lại sau", headers={"Retry-After": "3600"})
    hits.append(now_ts)
    _ip_hits[ip] = hits


def send_sms(phone: str, message: str) -> None:
    """Gửi SMS/ZNS qua nhà cung cấp đã cấu hình (eSMS, webhook/ZNS) hoặc ghi log khi DEV_MODE=1."""
    if DEV_MODE:
        log.warning("[DEV] SMS tới %s: %s", phone, message)
        return
    if SMS_PROVIDER == "esms":
        api_key = os.environ.get("ESMS_API_KEY", "")
        secret_key = os.environ.get("ESMS_SECRET_KEY", "")
        brandname = os.environ.get("ESMS_BRANDNAME", "")
        if not (api_key and secret_key):
            raise NotImplementedError("Thiếu ESMS_API_KEY hoặc ESMS_SECRET_KEY")
        payload = json.dumps({
            "ApiKey": api_key,
            "SecretKey": secret_key,
            "Phone": phone,
            "Content": message,
            "SmsType": "2" if brandname else "8",
            **({"Brandname": brandname} if brandname else {}),
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://rest.esms.vn/MainService.svc/json/SendMultipleMessage_V4_post_json/",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if str(data.get("CodeResult")) != "100":
                raise RuntimeError(f"eSMS error: {data.get('ErrorMessage') or data}")
        return
    if SMS_PROVIDER == "webhook":
        url = os.environ.get("SMS_WEBHOOK_URL", "")
        if not url:
            raise NotImplementedError("Thiếu SMS_WEBHOOK_URL")
        headers = {"Content-Type": "application/json"}
        token = os.environ.get("SMS_WEBHOOK_TOKEN", "")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            url,
            data=json.dumps({"phone": phone, "message": message}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status >= 400:
                raise RuntimeError(f"Webhook SMS HTTP {resp.status}")
        return
    raise NotImplementedError("Chưa cấu hình nhà cung cấp SMS")


def make_token(u: User) -> str:
    return jwt.encode({"sub": str(u.id), "exp": utcnow() + TOKEN_TTL}, SECRET, algorithm="HS256")


def current_user(authorization: Optional[str] = Header(None), db: Session = Depends(get_db)) -> User:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Chưa đăng nhập")
    try:
        data = jwt.decode(authorization[7:], SECRET, algorithms=["HS256"])
        user = db.get(User, uuid.UUID(data["sub"]))
    except (jwt.PyJWTError, ValueError, KeyError):
        raise HTTPException(401, "Token không hợp lệ hoặc đã hết hạn")
    # Vai trò và trạng thái luôn lấy từ database, nên đổi quyền hoặc khóa tài khoản có hiệu lực ngay
    if not user or not user.is_active:
        raise HTTPException(401, "Tài khoản không tồn tại hoặc đã bị khóa")
    return user


def require_role(*roles: str):
    def check(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(403, "Không đủ quyền")
        return user
    return check


# ---------------------------------------------------------------- Đường dẫn
router = APIRouter()


@router.post("/auth/send-otp")
def send_otp(body: SendOtpIn, request: Request, db: Session = Depends(get_db)):
    check_ip_rate_limit(request)
    phone, now = normalize_phone(body.phone), utcnow()
    recent = db.scalars(select(OtpCode).where(OtpCode.phone == phone, OtpCode.created_at > now - timedelta(hours=1))
                        .order_by(OtpCode.created_at.desc())).all()
    if len(recent) >= HOURLY_CAP:
        raise HTTPException(429, "Bạn đã xin mã quá nhiều lần, hãy thử lại sau 1 giờ", headers={"Retry-After": "3600"})
    if recent and now - aware(recent[0].created_at) < COOLDOWN:
        raise HTTPException(429, "Vui lòng đợi 60 giây trước khi xin mã mới", headers={"Retry-After": "60"})
    for old in db.scalars(select(OtpCode).where(OtpCode.phone == phone, OtpCode.consumed_at.is_(None))):
        old.consumed_at = now                                  # mã cũ mất hiệu lực khi có mã mới
    code = f"{secrets.randbelow(10 ** 6):06d}"
    db.add(OtpCode(phone=phone, code_hash=hash_code(phone, code), expires_at=now + OTP_TTL))
    msg = f"Ma OTP PlastConnect: {code}. Hieu luc 5 phut. Khong chia se ma nay."
    webotp_domain = os.environ.get("OTP_WEBOTP_DOMAIN", "").strip()
    if webotp_domain:
        msg += f"\n@{webotp_domain} #{code}"
    try:
        send_sms(phone, msg)
    except NotImplementedError:
        db.rollback()
        raise HTTPException(503, "Hệ thống chưa cấu hình gửi SMS")
    except (RuntimeError, urllib.error.URLError, TimeoutError) as exc:
        db.rollback()
        log.error("Lỗi gửi SMS tới %s: %s", phone, exc)
        raise HTTPException(502, "Không gửi được SMS qua nhà cung cấp, vui lòng thử lại")
    db.commit()
    out = {"ok": True, "expires_in": int(OTP_TTL.total_seconds()), "server_time": now.isoformat()}
    if DEV_MODE:
        out["demo_otp"] = code
    return out


@router.post("/auth/verify-otp")
def verify_otp(body: VerifyOtpIn, db: Session = Depends(get_db)):
    phone, now = normalize_phone(body.phone), utcnow()
    otp = db.scalars(select(OtpCode).where(OtpCode.phone == phone, OtpCode.consumed_at.is_(None))
                     .order_by(OtpCode.created_at.desc())).first()
    if not otp or aware(otp.expires_at) < now:
        raise HTTPException(400, "Mã không đúng hoặc đã hết hạn")
    if otp.attempts >= MAX_ATTEMPTS:
        raise HTTPException(429, "Nhập sai quá nhiều lần, hãy xin mã mới")
    if not hmac.compare_digest(hash_code(phone, body.code.strip()), otp.code_hash):
        otp.attempts += 1
        db.commit()
        raise HTTPException(400, "Mã không đúng hoặc đã hết hạn")

    user = db.scalar(select(User).where(User.phone == phone))
    if user is None:                                           # đăng ký lần đầu
        if phone in admin_phones():
            role = "ADMIN"
        else:
            role = (body.role or "").upper()
            if role == "ADMIN":
                raise HTTPException(403, "Không thể tự đăng ký quản trị viên")
            if role not in SELF_REGISTER:
                raise HTTPException(422, "Vai trò phải là FACTORY, WORKSHOP hoặc DEPOT")
        name = (body.name or "").strip()
        if len(name) < 2:
            raise HTTPException(422, "Cần nhập họ tên")
        user = User(phone=phone, name=name, role=role)
        db.add(user)
    elif not user.is_active:
        raise HTTPException(403, "Tài khoản đã bị khóa")
    otp.consumed_at = now                                      # mã chỉ dùng được một lần
    db.commit()
    return {"access_token": make_token(user), "token_type": "bearer", "user": user_out(user)}


@router.get("/me")
def me(user: User = Depends(current_user)):
    return user_out(user)


# ---------------------------------------------------------------- Quản trị
admin = APIRouter(prefix="/admin", tags=["admin"])


@admin.get("/users")
def list_users(role: Optional[str] = None, limit: int = 50, offset: int = 0,
               _: User = Depends(require_role("ADMIN")), db: Session = Depends(get_db)):
    q = select(User).order_by(User.created_at.desc()).limit(min(limit, 200)).offset(offset)
    if role:
        q = q.where(User.role == role.upper())
    return [user_out(u) for u in db.scalars(q)]


@admin.patch("/users/{user_id}")
def patch_user(user_id: uuid.UUID, body: AdminUserPatch,
               me_: User = Depends(require_role("ADMIN")), db: Session = Depends(get_db)):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "Không tìm thấy người dùng")
    if u.id == me_.id and ((body.role and body.role.upper() != "ADMIN") or body.is_active is False):
        raise HTTPException(400, "Không thể tự hạ quyền hoặc tự khóa tài khoản của chính mình")
    if body.role is not None:
        if body.role.upper() not in ROLES:
            raise HTTPException(422, "Vai trò không hợp lệ")
        u.role = body.role.upper()
    if body.name is not None:
        u.name = body.name.strip()
    if body.is_active is not None:
        u.is_active = body.is_active
    if body.organization_id is not None:
        u.organization_id = body.organization_id
    db.commit()
    log.warning("ADMIN %s đã sửa người dùng %s: %s", me_.phone, u.phone, body.model_dump(exclude_none=True))
    return user_out(u)


router.include_router(admin)
