"""Kết nối database SQLite (hoặc PostgreSQL qua DATABASE_URL).
Mặc định lưu toàn bộ tài khoản người dùng, mã xác thực email và bản ghi quay/chụp GPS vào file plastconnect.db.
"""
import os
from pathlib import Path
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "plastconnect.db"
DATABASE_URL = os.environ.get("DATABASE_URL", f"sqlite:///{DEFAULT_DB_PATH}")
if DATABASE_URL.startswith("postgres://"):          # một số dịch vụ cấp địa chỉ dạng cũ này
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

engine = create_engine(
    DATABASE_URL, pool_pre_ping=True,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def ensure_schema_compatible():
    """Nếu gặp bảng users kiểu cũ (chưa có cột email/password_hash) thì đổi tên backup để tạo schema mới không lỗi."""
    if not DATABASE_URL.startswith("sqlite"):
        return
    insp = inspect(engine)
    if insp.has_table("users"):
        cols = {c["name"] for c in insp.get_columns("users")}
        if "email" not in cols or "password_hash" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE users RENAME TO users_legacy_backup"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
