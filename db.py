"""Kết nối database SQLite (hoặc PostgreSQL qua DATABASE_URL).
Mặc định lưu toàn bộ tài khoản người dùng, mã xác thực email, bản ghi camera/GPS, tin đăng và lô hàng vào plastconnect.db.
"""
import os
from pathlib import Path
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "plastconnect.db"
DATABASE_URL = os.environ.get("DATABASE_URL", f"sqlite:///{DEFAULT_DB_PATH}")
if DATABASE_URL.startswith("postgres://"):          # một số dịch vụ cấp địa chỉ dạng cũ này
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)

engine = create_engine(
    DATABASE_URL, pool_pre_ping=True,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def ensure_schema_compatible():
    """Giữ tương thích khi nâng cấp từ bản cũ: sao lưu bảng users cũ (SQLite) và tự thêm cột mới nếu thiếu."""
    insp = inspect(engine)
    if DATABASE_URL.startswith("sqlite") and insp.has_table("users"):
        cols = {c["name"] for c in insp.get_columns("users")}
        if "email" not in cols or "password_hash" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE users RENAME TO users_legacy_backup"))
        else:
            extra_user_cols = {
                "tax_id": "VARCHAR(32) DEFAULT ''",
                "province": "VARCHAR(80) DEFAULT ''",
                "address": "VARCHAR(255) DEFAULT ''",
                "phones_json": "TEXT DEFAULT '[]'",
                "lat": "FLOAT",
                "lng": "FLOAT",
            }
            with engine.begin() as conn:
                for col_name, ddl in extra_user_cols.items():
                    if col_name not in cols:
                        conn.execute(text(f"ALTER TABLE users ADD COLUMN {col_name} {ddl}"))
    if insp.has_table("qc_records"):
        qcols = {c["name"] for c in insp.get_columns("qc_records")}
        if "media_url" not in qcols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE qc_records ADD COLUMN media_url VARCHAR(255) DEFAULT ''"))
    if insp.has_table("finance_payments"):
        pcols = {c["name"] for c in insp.get_columns("finance_payments")}
        extra_pay_cols = {
            "receipt_url": "VARCHAR(255) DEFAULT ''",
            "factory_confirmed": "BOOLEAN DEFAULT FALSE",
            "workshop_confirmed": "BOOLEAN DEFAULT FALSE",
            "webhook_matched": "BOOLEAN DEFAULT FALSE",
        }
        with engine.begin() as conn:
            for col_name, ddl in extra_pay_cols.items():
                if col_name not in pcols:
                    conn.execute(text(f"ALTER TABLE finance_payments ADD COLUMN {col_name} {ddl}"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
