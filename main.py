import logging
import os
from pathlib import Path

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select

import auth
import finance
from db import Base, DATABASE_URL, SessionLocal, engine, ensure_schema_compatible

ensure_schema_compatible()
Base.metadata.create_all(engine)

log = logging.getLogger("plastconnect")
with SessionLocal() as _db:
    _count = _db.scalar(select(func.count(auth.User.id))) or 0
    print(f"[PlastConnect] Database: {DATABASE_URL} | Tai khoan da luu: {_count}")

app = FastAPI(title="PlastConnect API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o for o in os.environ.get("CORS_ORIGINS", "http://localhost:5500").split(",") if o],
    allow_methods=["*"], allow_headers=["*"],
)
app.include_router(auth.router)
app.include_router(finance.router)
app.include_router(finance.campaigns_router)

WEB_DIR = Path(__file__).parent / "web"


@app.get("/")
def root():
    if WEB_DIR.is_dir():
        return RedirectResponse(url="/app/")
    return {"message": "Welcome to PlastConnect!", "status": "running", "database": "ready"}


@app.get("/health")
def health():
    return {"message": "Welcome to PlastConnect!", "status": "running", "database": "ready"}


@app.get("/factory-only")      # mẫu cách bảo vệ một đường dẫn theo vai trò
def factory_only(user=Depends(auth.require_role("FACTORY", "ADMIN"))):
    return {"ok": True, "message": f"Xin chào {user.name}"}


# Nếu có thư mục web/ thì phục vụ luôn giao diện tại http://localhost:8000/app/
# (cùng địa chỉ với backend nên không dính CORS). Không đặt mã nguồn hay database trong thư mục này.
WEB_DIR = Path(__file__).parent / "web"
if WEB_DIR.is_dir():
    app.mount("/app", StaticFiles(directory=WEB_DIR, html=True), name="web")
