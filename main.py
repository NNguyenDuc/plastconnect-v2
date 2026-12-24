import os
from pathlib import Path

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

import auth
from db import Base, engine

Base.metadata.create_all(engine)    # đơn giản cho giai đoạn thử; khi chạy thật nên dùng Alembic

app = FastAPI(title="PlastConnect Auth")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o for o in os.environ.get("CORS_ORIGINS", "http://localhost:5500").split(",") if o],
    allow_methods=["*"], allow_headers=["*"],
)
app.include_router(auth.router)


@app.get("/")
def root():
    return {"message": "Welcome to PlastConnect!", "status": "running"}


@app.get("/factory-only")      # mẫu cách bảo vệ một đường dẫn theo vai trò
def factory_only(user=Depends(auth.require_role("FACTORY", "ADMIN"))):
    return {"ok": True, "message": f"Xin chào {user.name}"}


# Nếu có thư mục web/ thì phục vụ luôn giao diện tại http://localhost:8000/app/
# (cùng địa chỉ với backend nên không dính CORS). Không đặt mã nguồn hay database trong thư mục này.
WEB_DIR = Path(__file__).parent / "web"
if WEB_DIR.is_dir():
    app.mount("/app", StaticFiles(directory=WEB_DIR, html=True), name="web")
