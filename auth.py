"""Đăng ký và đăng nhập bằng Email + Mật khẩu (kèm xác thực Email), hồ sơ người dùng,
lưu ảnh/video Camera GPS, tin đăng nguồn hàng và lô hàng giao dịch.

Biến môi trường:
  JWT_SECRET      bắt buộc, chuỗi bí mật dài và ngẫu nhiên
  EMAIL_DEV_MODE  đặt 1 khi thử: trả mã xác thực trong kết quả thay vì gửi email thật
  SMTP_HOST       máy chủ SMTP (mặc định smtp.gmail.com)
  SMTP_PORT       cổng SMTP (mặc định 587)
  SMTP_USER       email gửi đi (ví dụ Gmail của bạn)
  SMTP_PASS       mật khẩu ứng dụng (App Password)
  SMTP_FROM       tên/email hiển thị người gửi (mặc định lấy SMTP_USER)
  ADMIN_EMAILS    danh sách email được làm quản trị viên, ngăn cách bằng dấu phẩy
"""
import base64
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import smtplib
import time
from typing import Optional
import uuid

import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text, Uuid, func, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from db import Base, get_db

log = logging.getLogger("auth")
SECRET = os.environ["JWT_SECRET"]
_has_smtp = bool(os.environ.get("SMTP_USER", "").strip() and os.environ.get("SMTP_PASS", "").strip())
_dev_flag = os.environ.get("EMAIL_DEV_MODE")
if _dev_flag is None:
    DEV_MODE = (not _has_smtp) and (os.environ.get("OTP_DEV_MODE") == "1")
else:
    DEV_MODE = _dev_flag == "1"
CODE_TTL, COOLDOWN, TOKEN_TTL = timedelta(minutes=15), timedelta(seconds=60), timedelta(hours=12)
MAX_ATTEMPTS, HOURLY_CAP = 5, 8
IP_HOURLY_CAP = int(os.environ.get("AUTH_IP_HOURLY_CAP", "30"))
_ip_hits: dict[str, list[float]] = defaultdict(list)
ROLES = {"FACTORY", "WORKSHOP", "DEPOT", "ADMIN"}
SELF_REGISTER = ROLES - {"ADMIN"}          # quản trị viên không bao giờ tự đăng ký được

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MEDIA_DIR = Path(__file__).resolve().parent / "uploads"
MEDIA_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_MEDIA_EXTS = {"jpg", "jpeg", "png", "webp", "mp4", "webm"}
MAX_UPLOAD_BYTES = 25 * 1024 * 1024


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def aware(dt: datetime) -> datetime:       # SQLite trả về giờ không kèm múi giờ
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def normalize_email(raw: str) -> str:
    e = (raw or "").strip().lower()
    if not EMAIL_RE.fullmatch(e) or len(e) > 254:
        raise HTTPException(422, "Địa chỉ email không hợp lệ")
    return e


def normalize_phone_optional(raw: Optional[str]) -> Optional[str]:
    if not raw or not raw.strip():
        return None
    p = re.sub(r"[\s.\-()]", "", raw)
    if p.startswith("+84"):
        p = "0" + p[3:]
    elif p.startswith("84") and len(p) == 11:
        p = "0" + p[2:]
    if not re.fullmatch(r"0\d{9}", p):
        raise HTTPException(422, "Số điện thoại không hợp lệ")
    return p


def admin_emails() -> set[str]:
    out = set()
    for x in os.environ.get("ADMIN_EMAILS", "").split(","):
        if x.strip():
            out.add(normalize_email(x))
    return out


# ---------------------------------------------------------------- Mô hình dữ liệu
class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    phone: Mapped[Optional[str]] = mapped_column(String(15), nullable=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(256))
    role: Mapped[str] = mapped_column(String(16))
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(Uuid, nullable=True)
    plan_type: Mapped[str] = mapped_column(String(16), default="FREE")
    tax_id: Mapped[str] = mapped_column(String(32), default="")
    province: Mapped[str] = mapped_column(String(80), default="")
    address: Mapped[str] = mapped_column(String(255), default="")
    phones_json: Mapped[str] = mapped_column(Text, default="[]")
    lat: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    lng: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EmailCode(Base):
    __tablename__ = "email_codes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), index=True)
    code_hash: Mapped[str] = mapped_column(String(64))       # chỉ lưu bản băm, không lưu mã thô
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class QcRecord(Base):
    __tablename__ = "qc_records"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    user_email: Mapped[str] = mapped_column(String(255), index=True)
    media_type: Mapped[str] = mapped_column(String(16))         # photo | video
    media_url: Mapped[str] = mapped_column(String(255), default="")
    batch_code: Mapped[str] = mapped_column(String(64), default="")
    lat: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    lng: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    accuracy_m: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    address: Mapped[str] = mapped_column(String(500), default="")
    note: Mapped[str] = mapped_column(String(500), default="")
    duration_sec: Mapped[int] = mapped_column(Integer, default=0)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Listing(Base):
    __tablename__ = "listings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    user_email: Mapped[str] = mapped_column(String(255), index=True)
    user_name: Mapped[str] = mapped_column(String(120), default="")
    listing_type: Mapped[str] = mapped_column(String(16), default="sell")   # sell | buy
    material: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(200))
    tons: Mapped[float] = mapped_column(Float, default=0.0)
    price_vnd: Mapped[int] = mapped_column(Integer, default=0)
    province: Mapped[str] = mapped_column(String(80), default="")
    thumb: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class BatchOrder(Base):
    __tablename__ = "batch_orders"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(64), index=True)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    yard_name: Mapped[str] = mapped_column(String(160))
    material: Mapped[str] = mapped_column(String(32))
    tons: Mapped[float] = mapped_column(Float, default=0.0)
    amount_vnd: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16), default="pending")       # pending | paid
    invoice_serial: Mapped[str] = mapped_column(String(64), default="")
    tax_id: Mapped[str] = mapped_column(String(32), default="")
    bank_name: Mapped[str] = mapped_column(String(80), default="")
    account_no: Mapped[str] = mapped_column(String(64), default="")
    thumb: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------- Dữ liệu vào ra
class RegisterIn(BaseModel):
    email: str
    password: str
    name: str
    role: str
    phone: Optional[str] = None
    tax_id: Optional[str] = ""


class VerifyEmailIn(BaseModel):
    email: str
    code: str


class ResendIn(BaseModel):
    email: str


class LoginIn(BaseModel):
    email: str
    password: str


class MePatchIn(BaseModel):
    name: Optional[str] = None
    phone: Optional[str] = None
    phones: Optional[list[str]] = None
    tax_id: Optional[str] = None
    province: Optional[str] = None
    address: Optional[str] = None
    lat: Optional[float] = None
    lng: Optional[float] = None


class AdminUserPatch(BaseModel):
    name: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None
    is_verified: Optional[bool] = None
    organization_id: Optional[uuid.UUID] = None


def _parse_phones(u: User) -> list[str]:
    try:
        arr = json.loads(u.phones_json or "[]")
        if isinstance(arr, list):
            out = [str(x).strip() for x in arr if str(x).strip()]
            if u.phone and u.phone not in out:
                out.insert(0, u.phone)
            return out[:5]
    except (ValueError, TypeError):
        pass
    return [u.phone] if u.phone else []


def user_out(u: User) -> dict:
    return {
        "id": str(u.id),
        "email": u.email,
        "name": u.name,
        "phone": u.phone,
        "phones": _parse_phones(u),
        "role": u.role,
        "plan_type": u.plan_type,
        "tax_id": u.tax_id or "",
        "province": u.province or "",
        "address": u.address or "",
        "lat": u.lat,
        "lng": u.lng,
        "organization_id": str(u.organization_id) if u.organization_id else None,
        "is_verified": u.is_verified,
        "is_active": u.is_active,
    }


# ---------------------------------------------------------------- Bảo mật & Email
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"{salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split("$", 1)
        dk = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(dk.hex(), dk_hex)
    except (ValueError, TypeError):
        return False


def hash_code(email: str, code: str) -> str:
    return hmac.new(SECRET.encode(), f"email:{email}:{code}".encode(), hashlib.sha256).hexdigest()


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
        raise HTTPException(429, "Quá nhiều yêu cầu từ địa chỉ mạng này, hãy thử lại sau", headers={"Retry-After": "3600"})
    hits.append(now_ts)
    _ip_hits[ip] = hits


def send_verification_email(to_email: str, name: str, code: str) -> None:
    """Gửi mã xác thực 6 số tới email qua EMAIL_WEBHOOK_URL (HTTPS), SMTP hoặc ghi log khi DEV_MODE=1."""
    if DEV_MODE:
        log.warning("[DEV] Email xác thực tới %s (%s): %s", to_email, name, code)
        return
    webhook_url = os.environ.get("EMAIL_WEBHOOK_URL", "").strip()
    if webhook_url:
        import urllib.request
        payload = json.dumps({
            "to": to_email,
            "name": name,
            "code": code,
            "subject": f"Mã xác minh đăng ký PlastConnect: {code}",
        }).encode("utf-8")
        req = urllib.request.Request(
            webhook_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status >= 400:
                raise RuntimeError(f"Webhook email error HTTP {resp.status}")
        return
    host = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASS", "").strip()
    sender = os.environ.get("SMTP_FROM", user).strip() or user
    if not (user and password):
        raise NotImplementedError("Chưa cấu hình EMAIL_WEBHOOK_URL hoặc SMTP_USER / SMTP_PASS để gửi email")

    msg = EmailMessage()
    msg["Subject"] = f"[PlastConnect] Mã xác thực tài khoản: {code}"
    msg["From"] = sender
    msg["To"] = to_email
    msg.set_content(
        f"Xin chào {name},\n\n"
        f"Mã xác thực đăng ký tài khoản PlastConnect của bạn là: {code}\n"
        f"Mã có hiệu lực trong 15 phút. Không chia sẻ mã này cho người khác.\n"
    )
    msg.add_alternative(
        f"""<div style="font-family:sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #e5e7eb;border-radius:12px;">
          <h2 style="color:#14332D;margin-top:0;">Xác thực tài khoản PlastConnect</h2>
          <p>Xin chào <b>{name}</b>,</p>
          <p>Mã xác thực email của bạn là:</p>
          <div style="font-size:28px;font-weight:800;letter-spacing:6px;color:#2F7352;background:#f3f7f5;padding:14px;text-align:center;border-radius:10px;margin:16px 0;">{code}</div>
          <p style="color:#6b7280;font-size:13px;">Mã có hiệu lực trong 15 phút. Nếu bạn không thực hiện yêu cầu này, hãy bỏ qua email này.</p>
        </div>""",
        subtype="html",
    )

    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=15) as s:
            s.login(user, password)
            s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=15) as s:
            s.ehlo()
            s.starttls()
            s.login(user, password)
            s.send_message(msg)


def _issue_email_code(email: str, name: str, db: Session) -> str:
    now = utcnow()
    recent = db.scalars(
        select(EmailCode)
        .where(EmailCode.email == email, EmailCode.created_at > now - timedelta(hours=1))
        .order_by(EmailCode.created_at.desc())
    ).all()
    if len(recent) >= HOURLY_CAP:
        raise HTTPException(429, "Bạn đã yêu cầu gửi email quá nhiều lần, hãy thử lại sau 1 giờ", headers={"Retry-After": "3600"})
    if recent and now - aware(recent[0].created_at) < COOLDOWN:
        raise HTTPException(429, "Vui lòng đợi 60 giây trước khi gửi lại email", headers={"Retry-After": "60"})
    for old in db.scalars(select(EmailCode).where(EmailCode.email == email, EmailCode.consumed_at.is_(None))):
        old.consumed_at = now
    code = f"{secrets.randbelow(10 ** 6):06d}"
    db.add(EmailCode(email=email, code_hash=hash_code(email, code), expires_at=now + CODE_TTL))
    try:
        send_verification_email(email, name, code)
    except NotImplementedError:
        db.rollback()
        raise HTTPException(503, "Hệ thống chưa cấu hình máy chủ gửi email (SMTP)")
    except (smtplib.SMTPException, OSError) as exc:
        db.rollback()
        log.error("Lỗi gửi email tới %s: %s", email, exc)
        raise HTTPException(502, "Không gửi được email xác thực, vui lòng thử lại")
    db.commit()
    return code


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


@router.post("/auth/register")
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db)):
    check_ip_rate_limit(request)
    email = normalize_email(body.email)
    phone = normalize_phone_optional(body.phone)
    name = (body.name or "").strip()
    if len(name) < 2:
        raise HTTPException(422, "Cần nhập họ tên (tối thiểu 2 ký tự)")
    if len(body.password or "") < 6:
        raise HTTPException(422, "Mật khẩu phải có ít nhất 6 ký tự")

    if email in admin_emails():
        role = "ADMIN"
    else:
        role = (body.role or "").upper()
        if role == "ADMIN":
            raise HTTPException(403, "Không thể tự đăng ký quản trị viên")
        if role not in SELF_REGISTER:
            raise HTTPException(422, "Vai trò phải là FACTORY, WORKSHOP hoặc DEPOT")

    existing = db.scalar(select(User).where(User.email == email))
    if existing and existing.is_verified:
        raise HTTPException(409, "Email này đã được đăng ký, vui lòng đăng nhập")

    pw_hash = hash_password(body.password)
    tax_id = (body.tax_id or "").strip()[:32]
    phones_json = json.dumps([phone] if phone else [])
    if existing:
        existing.name = name
        existing.role = role
        existing.phone = phone
        existing.phones_json = phones_json
        existing.tax_id = tax_id
        existing.password_hash = pw_hash
        user = existing
    else:
        user = User(
            email=email,
            phone=phone,
            phones_json=phones_json,
            tax_id=tax_id,
            name=name,
            password_hash=pw_hash,
            role=role,
            is_verified=False,
        )
        db.add(user)
    db.flush()

    code = _issue_email_code(email, name, db)
    out = {"ok": True, "email": email, "expires_in": int(CODE_TTL.total_seconds())}
    if DEV_MODE:
        out["demo_code"] = code
    return out


@router.post("/auth/resend-verification")
def resend_verification(body: ResendIn, request: Request, db: Session = Depends(get_db)):
    check_ip_rate_limit(request)
    email = normalize_email(body.email)
    user = db.scalar(select(User).where(User.email == email))
    if not user:
        raise HTTPException(404, "Email chưa được đăng ký")
    if user.is_verified:
        raise HTTPException(400, "Tài khoản này đã xác thực email rồi")
    code = _issue_email_code(email, user.name, db)
    out = {"ok": True, "email": email, "expires_in": int(CODE_TTL.total_seconds())}
    if DEV_MODE:
        out["demo_code"] = code
    return out


@router.post("/auth/verify-email")
def verify_email(body: VerifyEmailIn, db: Session = Depends(get_db)):
    email, now = normalize_email(body.email), utcnow()
    rec = db.scalars(
        select(EmailCode)
        .where(EmailCode.email == email, EmailCode.consumed_at.is_(None))
        .order_by(EmailCode.created_at.desc())
    ).first()
    if not rec or aware(rec.expires_at) < now:
        raise HTTPException(400, "Mã xác thực không đúng hoặc đã hết hạn")
    if rec.attempts >= MAX_ATTEMPTS:
        raise HTTPException(429, "Nhập sai quá nhiều lần, hãy yêu cầu gửi lại mã mới")
    if not hmac.compare_digest(hash_code(email, body.code.strip()), rec.code_hash):
        rec.attempts += 1
        db.commit()
        raise HTTPException(400, "Mã xác thực không đúng hoặc đã hết hạn")

    user = db.scalar(select(User).where(User.email == email))
    if not user:
        raise HTTPException(404, "Không tìm thấy tài khoản")
    if not user.is_active:
        raise HTTPException(403, "Tài khoản đã bị khóa")

    user.is_verified = True
    rec.consumed_at = now
    db.commit()
    return {"access_token": make_token(user), "token_type": "bearer", "user": user_out(user)}


@router.post("/auth/login")
def login(body: LoginIn, db: Session = Depends(get_db)):
    email = normalize_email(body.email)
    user = db.scalar(select(User).where(User.email == email))
    if not user or not verify_password(body.password or "", user.password_hash):
        raise HTTPException(401, "Email hoặc mật khẩu không đúng")
    if not user.is_verified:
        raise HTTPException(403, "Email chưa được xác thực, vui lòng kiểm tra hộp thư để nhập mã")
    if not user.is_active:
        raise HTTPException(403, "Tài khoản đã bị khóa")
    return {"access_token": make_token(user), "token_type": "bearer", "user": user_out(user)}


class ForgotPasswordIn(BaseModel):
    email: str


class ResetPasswordIn(BaseModel):
    email: str
    code: str
    new_password: str


@router.post("/auth/forgot-password")
def forgot_password(body: ForgotPasswordIn, request: Request, db: Session = Depends(get_db)):
    check_ip_rate_limit(request)
    email = normalize_email(body.email)
    user = db.scalar(select(User).where(User.email == email))
    if not user:
        raise HTTPException(404, "Email này chưa được đăng ký trong hệ thống")
    if not user.is_active:
        raise HTTPException(403, "Tài khoản đã bị khóa")
    code = _issue_email_code(email, user.name, db)
    out = {"ok": True, "email": email, "expires_in": int(CODE_TTL.total_seconds())}
    if DEV_MODE:
        out["demo_code"] = code
    return out


@router.post("/auth/reset-password")
def reset_password(body: ResetPasswordIn, db: Session = Depends(get_db)):
    email, now = normalize_email(body.email), utcnow()
    if len(body.new_password or "") < 6:
        raise HTTPException(422, "Mật khẩu mới phải có ít nhất 6 ký tự")
    rec = db.scalars(
        select(EmailCode)
        .where(EmailCode.email == email, EmailCode.consumed_at.is_(None))
        .order_by(EmailCode.created_at.desc())
    ).first()
    if not rec or aware(rec.expires_at) < now:
        raise HTTPException(400, "Mã xác thực không đúng hoặc đã hết hạn")
    if rec.attempts >= MAX_ATTEMPTS:
        raise HTTPException(429, "Nhập sai quá nhiều lần, hãy yêu cầu gửi lại mã mới")
    if not hmac.compare_digest(hash_code(email, body.code.strip()), rec.code_hash):
        rec.attempts += 1
        db.commit()
        raise HTTPException(400, "Mã xác thực không đúng hoặc đã hết hạn")

    user = db.scalar(select(User).where(User.email == email))
    if not user:
        raise HTTPException(404, "Không tìm thấy tài khoản")
    if not user.is_active:
        raise HTTPException(403, "Tài khoản đã bị khóa")

    user.password_hash = hash_password(body.new_password)
    user.is_verified = True
    rec.consumed_at = now
    db.commit()
    return {"access_token": make_token(user), "token_type": "bearer", "user": user_out(user)}


@router.get("/me")
def me(user: User = Depends(current_user)):
    return user_out(user)


@router.patch("/me")
def update_me(body: MePatchIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if body.name is not None:
        nm = body.name.strip()
        if len(nm) < 2:
            raise HTTPException(422, "Tên hiển thị tối thiểu 2 ký tự")
        user.name = nm[:120]
    if body.phone is not None:
        user.phone = normalize_phone_optional(body.phone)
    if body.phones is not None:
        cleaned = []
        for raw in body.phones[:5]:
            p = normalize_phone_optional(raw)
            if p and p not in cleaned:
                cleaned.append(p)
        user.phones_json = json.dumps(cleaned)
        if cleaned and not user.phone:
            user.phone = cleaned[0]
    if body.tax_id is not None:
        user.tax_id = body.tax_id.strip()[:32]
    if body.province is not None:
        user.province = body.province.strip()[:80]
    if body.address is not None:
        user.address = body.address.strip()[:255]
    if body.lat is not None and body.lng is not None:
        user.lat = float(body.lat)
        user.lng = float(body.lng)
    db.commit()
    db.refresh(user)
    return user_out(user)


# ---------------------------------------------------------------- Vựa & Bản đồ thực
@router.get("/yards")
def list_yards(user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Trả danh sách các xưởng/vựa đã đăng ký, xác thực và cập nhật tọa độ GPS thật."""
    rows = db.scalars(
        select(User)
        .where(
            User.is_active.is_(True),
            User.is_verified.is_(True),
            User.role.in_(["WORKSHOP", "DEPOT"]),
            User.lat.is_not(None),
            User.lng.is_not(None),
            User.id != user.id,
        )
        .order_by(User.created_at.desc())
        .limit(50)
    ).all()
    return [
        {
            "id": str(u.id),
            "code": u.role[:3] + "-" + str(u.id)[:4].upper(),
            "name": u.name,
            "role": u.role,
            "province": u.province or "",
            "address": u.address or "",
            "phone": u.phone or "",
            "tax_id": u.tax_id or "",
            "lat": u.lat,
            "lng": u.lng,
        }
        for u in rows
    ]


# ---------------------------------------------------------------- Camera & GPS Records
class QcUploadIn(BaseModel):
    data_url: str
    ext: Optional[str] = None


class QcRecordIn(BaseModel):
    media_type: str = "photo"
    media_url: str = ""
    batch_code: str = ""
    lat: Optional[float] = None
    lng: Optional[float] = None
    accuracy_m: Optional[int] = None
    address: str = ""
    note: str = ""
    duration_sec: int = 0


def qc_record_out(r: QcRecord) -> dict:
    return {
        "id": r.id,
        "media_type": r.media_type,
        "media_url": r.media_url or "",
        "batch_code": r.batch_code,
        "lat": r.lat,
        "lng": r.lng,
        "accuracy_m": r.accuracy_m,
        "address": r.address,
        "note": r.note,
        "duration_sec": r.duration_sec,
        "captured_at": aware(r.captured_at).isoformat(),
    }


@router.post("/qc/upload")
async def upload_qc_media(request: Request, user: User = Depends(current_user)):
    """Lưu ảnh/video quay chụp thật vào thư mục uploads/ của server."""
    ctype = (request.headers.get("content-type") or "").lower()
    raw_bytes = b""
    ext = ""

    if "application/json" in ctype:
        body = await request.json()
        data_url = str(body.get("data_url") or "")
        ext = str(body.get("ext") or "").lower().lstrip(".")
        if data_url.startswith("data:") and ";base64," in data_url:
            header, b64 = data_url.split(";base64,", 1)
            mime = header[5:].split(";")[0].lower()
            if not ext:
                ext = mime.split("/")[-1].replace("jpeg", "jpg")
            raw_bytes = base64.b64decode(b64)
        else:
            raise HTTPException(422, "Thiếu dữ liệu base64 hợp lệ")
    else:
        raw_bytes = await request.body()
        ext = (request.headers.get("x-file-ext") or ctype.split("/")[-1].split(";")[0] or "webm").lower().lstrip(".")
        if ext == "jpeg":
            ext = "jpg"

    if ext not in ALLOWED_MEDIA_EXTS:
        raise HTTPException(422, "Định dạng file không hỗ trợ (chỉ nhận jpg, png, webp, mp4, webm)")
    if not raw_bytes or len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "File rỗng hoặc vượt quá 25 MB")

    fname = f"{user.id.hex[:8]}_{uuid.uuid4().hex[:12]}.{ext}"
    (MEDIA_DIR / fname).write_bytes(raw_bytes)
    return {"media_url": f"/qc/media/{fname}", "size": len(raw_bytes)}


@router.get("/qc/media/{filename}")
def get_qc_media(filename: str):
    safe_name = Path(filename).name
    if safe_name != filename or "." not in safe_name:
        raise HTTPException(404, "Không tìm thấy file")
    path = MEDIA_DIR / safe_name
    if not path.is_file():
        raise HTTPException(404, "Không tìm thấy file")
    return FileResponse(path)


@router.post("/qc/records")
def create_qc_record(body: QcRecordIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    mt = body.media_type.lower().strip()
    if mt not in {"photo", "video"}:
        raise HTTPException(422, "media_type phải là photo hoặc video")
    rec = QcRecord(
        user_id=user.id,
        user_email=user.email,
        media_type=mt,
        media_url=(body.media_url or "").strip()[:255],
        batch_code=(body.batch_code or "").strip()[:64],
        lat=body.lat,
        lng=body.lng,
        accuracy_m=body.accuracy_m,
        address=(body.address or "").strip()[:500],
        note=(body.note or "").strip()[:500],
        duration_sec=max(0, int(body.duration_sec or 0)),
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return qc_record_out(rec)


@router.get("/qc/records")
def list_qc_records(limit: int = 30, user: User = Depends(current_user), db: Session = Depends(get_db)):
    q = (
        select(QcRecord)
        .where(QcRecord.user_id == user.id)
        .order_by(QcRecord.captured_at.desc())
        .limit(min(max(limit, 1), 100))
    )
    return [qc_record_out(r) for r in db.scalars(q)]


# ---------------------------------------------------------------- Tin đăng nguồn hàng
class ListingIn(BaseModel):
    type: str = "sell"
    material: str
    title: str
    tons: float
    priceVnd: int
    province: str = ""
    thumb: str = ""


def listing_out(l: Listing) -> dict:
    return {
        "id": l.id,
        "type": l.listing_type,
        "material": l.material,
        "title": l.title,
        "tons": l.tons,
        "priceVnd": l.price_vnd,
        "province": l.province,
        "thumb": l.thumb,
        "userName": l.user_name,
        "createdAt": aware(l.created_at).strftime("%d/%m/%Y %H:%M"),
    }


@router.get("/listings")
def list_listings(scope: str = "mine", user: User = Depends(current_user), db: Session = Depends(get_db)):
    q = select(Listing).order_by(Listing.created_at.desc()).limit(100)
    if scope != "all":
        q = q.where(Listing.user_id == user.id)
    return [listing_out(l) for l in db.scalars(q)]


@router.post("/listings")
def create_listing(body: ListingIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    lt = body.type.lower().strip()
    if lt not in {"sell", "buy"}:
        raise HTTPException(422, "Loại tin phải là sell hoặc buy")
    title = (body.title or "").strip()
    if len(title) < 3:
        raise HTTPException(422, "Tiêu đề tin tối thiểu 3 ký tự")
    if body.tons <= 0 or body.priceVnd <= 0:
        raise HTTPException(422, "Sản lượng và đơn giá phải lớn hơn 0")
    row = Listing(
        user_id=user.id,
        user_email=user.email,
        user_name=user.name,
        listing_type=lt,
        material=body.material.strip()[:32],
        title=title[:200],
        tons=float(body.tons),
        price_vnd=int(body.priceVnd),
        province=(body.province or user.province or "").strip()[:80],
        thumb=(body.thumb or "").strip()[:500],
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return listing_out(row)


@router.delete("/listings/{listing_id}")
def delete_listing(listing_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.get(Listing, listing_id)
    if not row or row.user_id != user.id:
        raise HTTPException(404, "Không tìm thấy tin đăng")
    db.delete(row)
    db.commit()
    return {"ok": True}


# ---------------------------------------------------------------- Lô hàng giao dịch
class BatchIn(BaseModel):
    yardName: str
    material: str
    tons: float
    amountVnd: int
    taxId: str = ""
    bankName: str = ""
    accountNo: str = ""
    thumb: str = ""


class BatchPatchIn(BaseModel):
    status: str


def batch_out(b: BatchOrder) -> dict:
    return {
        "id": b.code,
        "dbId": b.id,
        "yardName": b.yard_name,
        "material": b.material,
        "tons": b.tons,
        "amountVnd": b.amount_vnd,
        "status": b.status,
        "invoiceSerial": b.invoice_serial,
        "taxId": b.tax_id,
        "bankName": b.bank_name,
        "accountNo": b.account_no,
        "thumb": b.thumb,
        "createdAt": aware(b.created_at).strftime("%d/%m/%Y %H:%M"),
    }


@router.get("/batches")
def list_batches(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(BatchOrder).where(BatchOrder.user_id == user.id).order_by(BatchOrder.created_at.desc()).limit(100)
    ).all()
    return [batch_out(b) for b in rows]


@router.post("/batches")
def create_batch(body: BatchIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if body.tons <= 0 or body.amountVnd <= 0:
        raise HTTPException(422, "Sản lượng và số tiền phải lớn hơn 0")
    cnt = db.scalar(select(func.count(BatchOrder.id)).where(BatchOrder.user_id == user.id)) or 0
    mat = (body.material or "PP").split("/")[0].strip().upper()[:10]
    code = f"BATCH-{mat}-{cnt + 1:02d}"
    row = BatchOrder(
        code=code,
        user_id=user.id,
        yard_name=body.yardName.strip()[:160],
        material=body.material.strip()[:32],
        tons=float(body.tons),
        amount_vnd=int(body.amountVnd),
        status="pending",
        invoice_serial=f"1C26TAA-{10000 + cnt + 1:06d}",
        tax_id=(body.taxId or "").strip()[:32],
        bank_name=(body.bankName or "").strip()[:80],
        account_no=(body.accountNo or "").strip()[:64],
        thumb=(body.thumb or "").strip()[:500],
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return batch_out(row)


@router.patch("/batches/{batch_code}")
def update_batch(batch_code: str, body: BatchPatchIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    st = body.status.lower().strip()
    if st not in {"pending", "paid"}:
        raise HTTPException(422, "Trạng thái phải là pending hoặc paid")
    row = db.scalar(select(BatchOrder).where(BatchOrder.user_id == user.id, BatchOrder.code == batch_code))
    if not row:
        raise HTTPException(404, "Không tìm thấy lô hàng")
    row.status = st
    db.commit()
    db.refresh(row)
    return batch_out(row)


@router.get("/auth/stats")
def auth_stats(db: Session = Depends(get_db)):
    total_users = db.scalar(select(func.count(User.id))) or 0
    total_qc = db.scalar(select(func.count(QcRecord.id))) or 0
    total_listings = db.scalar(select(func.count(Listing.id))) or 0
    total_batches = db.scalar(select(func.count(BatchOrder.id))) or 0
    return {
        "total_users": total_users,
        "total_qc_records": total_qc,
        "total_listings": total_listings,
        "total_batches": total_batches,
    }


# ---------------------------------------------------------------- Quản trị
admin = APIRouter(prefix="/admin", tags=["admin"])


@admin.get("/users")
def list_users(
    role: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    _: User = Depends(require_role("ADMIN")),
    db: Session = Depends(get_db),
):
    q = select(User).order_by(User.created_at.desc()).limit(min(limit, 200)).offset(offset)
    if role:
        q = q.where(User.role == role.upper())
    return [user_out(u) for u in db.scalars(q)]


@admin.patch("/users/{user_id}")
def patch_user(
    user_id: uuid.UUID,
    body: AdminUserPatch,
    me_: User = Depends(require_role("ADMIN")),
    db: Session = Depends(get_db),
):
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
    if body.is_verified is not None:
        u.is_verified = body.is_verified
    if body.organization_id is not None:
        u.organization_id = body.organization_id
    db.commit()
    log.warning("ADMIN %s đã sửa người dùng %s: %s", me_.email, u.email, body.model_dump(exclude_none=True))
    return user_out(u)


router.include_router(admin)
