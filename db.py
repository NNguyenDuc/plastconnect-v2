"""Kết nối database. Nếu backend của bạn đã có sẵn engine, Base và get_db thì xóa file này
và đổi dòng `from db import Base, get_db` trong auth.py cho trỏ vào chỗ của bạn."""
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./auth_demo.db")
if DATABASE_URL.startswith("postgres://"):          # một số dịch vụ cấp địa chỉ dạng cũ này
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

engine = create_engine(
    DATABASE_URL, pool_pre_ping=True,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
