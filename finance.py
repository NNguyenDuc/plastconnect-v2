"""Module Tài chính, VietQR, Đối soát 4 cờ, Bảng kê thu mua TT133, Xuất Excel (.xlsx) & Hồ sơ tín nhiệm.
Tích hợp trực tiếp vào backend chính để chạy ổn định trên cùng domain, không phụ thuộc server ngoài.
Mỗi tài khoản mới bắt đầu sạch dữ liệu (cô lập theo user_id).
"""
import io
import json
import uuid
import zipfile
from datetime import datetime, timezone
from urllib.parse import quote
from xml.sax.saxutils import escape as xml_escape

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text, func, select
from sqlalchemy.orm import Mapped, Session, mapped_column

import auth
from db import Base, get_db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# ORM Models (lưu trong plastconnect.db / PostgreSQL)
# ---------------------------------------------------------------------------

class LotCommitment(Base):
    __tablename__ = "lot_commitments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(index=True)
    lot_code: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    workshop_id: Mapped[str] = mapped_column(String(64), default="WS-01", index=True)
    factory_id: Mapped[str] = mapped_column(String(64), default="FAC-01")
    material: Mapped[str] = mapped_column(String(32), default="PP")
    weight_kg: Mapped[float] = mapped_column(Float, default=0.0)
    unit_price_vnd: Mapped[float] = mapped_column(Float, default=14000.0)
    total_amount_vnd: Mapped[float] = mapped_column(Float, default=0.0)
    status: Mapped[str] = mapped_column(String(32), default="CONFIRMED")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FinancePayment(Base):
    __tablename__ = "finance_payments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(index=True)
    lot_code: Mapped[str] = mapped_column(String(40), index=True)
    stage: Mapped[str] = mapped_column(String(16), default="ADV")  # ADV | FIN
    amount_vnd: Mapped[float] = mapped_column(Float, default=0.0)
    bank_bin: Mapped[str] = mapped_column(String(24), default="970436")  # Vietcombank
    account_no: Mapped[str] = mapped_column(String(40), default="")
    account_name: Mapped[str] = mapped_column(String(120), default="")
    qr_url: Mapped[str] = mapped_column(String(500), default="")
    receipt_url: Mapped[str] = mapped_column(String(255), default="")
    factory_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    workshop_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    webhook_matched: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(24), default="PENDING")  # PENDING | PAID
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FinanceAdjustment(Base):
    __tablename__ = "finance_adjustments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(index=True)
    lot_code: Mapped[str] = mapped_column(String(40), index=True)
    adjustment_type: Mapped[str] = mapped_column(String(40), default="MOISTURE_DEDUCTION")
    reason: Mapped[str] = mapped_column(String(160), default="Điều chỉnh độ ẩm / tạp chất")
    delta_kg: Mapped[float] = mapped_column(Float, default=0.0)
    delta_amount: Mapped[float] = mapped_column(Float, default=0.0)
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ReconciliationRecord(Base):
    __tablename__ = "reconciliation_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(index=True)
    lot_code: Mapped[str] = mapped_column(String(40), index=True)
    workshop_id: Mapped[str] = mapped_column(String(64), default="WS-01")
    factory_id: Mapped[str] = mapped_column(String(64), default="FAC-01")
    status: Mapped[str] = mapped_column(String(32), default="NEED_REVIEW")
    flags_json: Mapped[str] = mapped_column(Text, default="[]")
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PurchaseStatement(Base):
    __tablename__ = "purchase_statements"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(index=True)
    workshop_id: Mapped[str] = mapped_column(String(64), default="WS-01", index=True)
    month: Mapped[str] = mapped_column(String(16), default="", index=True)
    purchase_date: Mapped[str] = mapped_column(String(20), default="")
    seller_name: Mapped[str] = mapped_column(String(140))
    material: Mapped[str] = mapped_column(String(32), default="PP")
    weight_kg: Mapped[float] = mapped_column(Float, default=0.0)
    total_amount: Mapped[float] = mapped_column(Float, default=0.0)
    payment_method: Mapped[str] = mapped_column(String(24), default="BANK_TRANSFER")
    non_cash_warning: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CreditConsent(Base):
    __tablename__ = "credit_consents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(index=True)
    workshop_id: Mapped[str] = mapped_column(String(64), default="WS-01", index=True)
    consent_granted: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

class CommitmentCreateIn(BaseModel):
    lot_code: str = Field("", max_length=40)
    workshop_id: str = Field("WS-01", max_length=64)
    factory_id: str = Field("FAC-01", max_length=64)
    material: str = Field("PP", max_length=32)
    weight_kg: float = Field(gt=0)
    unit_price_vnd: float = Field(14000, gt=0)


class CommitmentStatusPatch(BaseModel):
    status: str = Field(min_length=2, max_length=32)


class SettlementCalcIn(BaseModel):
    lot_code: str = Field(min_length=1, max_length=40)
    total_amount_vnd: float = Field(gt=0)
    advance_percent: float = Field(90, ge=85, le=90)


class VietQrCreateIn(BaseModel):
    lot_code: str = Field(min_length=1, max_length=40)
    stage: str = Field("ADV", pattern="^(ADV|FIN)$")
    amount_vnd: float = Field(gt=0)
    bank_bin: str = Field("970436", max_length=24)
    account_no: str = Field("", max_length=40)
    account_name: str = Field("", max_length=120)


class PaymentReceiptIn(BaseModel):
    receipt_url: str = Field(..., min_length=1, max_length=255)


class PaymentConfirmIn(BaseModel):
    side: str = Field(..., pattern="^(factory|workshop)$")


class BankWebhookIn(BaseModel):
    content: str = Field(..., min_length=4, max_length=400)
    amount_vnd: float = Field(gt=0)
    reference: str = Field("", max_length=120)


class ReconciliationEvalIn(BaseModel):
    lot_code: str = Field(min_length=1, max_length=40)
    workshop_id: str = Field("WS-01", max_length=64)
    factory_id: str = Field("FAC-01", max_length=64)


class AdjustmentIn(BaseModel):
    lot_code: str = Field(min_length=1, max_length=40)
    adjustment_type: str = Field("MOISTURE_DEDUCTION", max_length=40)
    reason: str = Field("Trừ độ ẩm / tạp chất", max_length=160)
    delta_kg: float = 0.0
    delta_amount: float = 0.0
    note: str = Field("", max_length=400)


class StatementCreateIn(BaseModel):
    workshop_id: str = Field("WS-01", max_length=64)
    month: str = Field("", max_length=16)
    purchase_date: str = Field(..., min_length=8, max_length=20)
    seller_name: str = Field(..., min_length=1, max_length=140)
    material: str = Field("PP", max_length=32)
    weight_kg: float = Field(gt=0)
    total_amount: float = Field(gt=0)
    payment_method: str = Field("BANK_TRANSFER", max_length=24)


class ConsentPatchIn(BaseModel):
    consent_granted: bool


# ---------------------------------------------------------------------------
# Helpers & Pure-Python OOXML (.xlsx) Builder
# ---------------------------------------------------------------------------

def _col_letter(idx: int) -> str:
    res = ""
    n = idx
    while n > 0:
        n, rem = divmod(n - 1, 26)
        res = chr(65 + rem) + res
    return res


def build_xlsx_bytes(sheet_title: str, rows: list[list[object]]) -> bytes:
    """Tạo file Excel (.xlsx) chuẩn OOXML hoàn chỉnh bằng Python chuẩn (không cần openpyxl)."""
    row_xml_parts = []
    for r_idx, row in enumerate(rows, start=1):
        cells = []
        for c_idx, val in enumerate(row, start=1):
            ref = f"{_col_letter(c_idx)}{r_idx}"
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                cells.append(f'<c r="{ref}"><v>{val}</v></c>')
            else:
                txt = xml_escape("" if val is None else str(val))
                cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{txt}</t></is></c>')
        row_xml_parts.append(f'<row r="{r_idx}">{"".join(cells)}</row>')

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(row_xml_parts)}</sheetData>'
        '</worksheet>'
    )
    safe_title = xml_escape(sheet_title[:31] or "TT133")
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets><sheet name="{safe_title}" sheetId="1" r:id="rId1"/></sheets>'
        '</workbook>'
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '</Types>'
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        '</Relationships>'
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        '</Relationships>'
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return buf.getvalue()


def _commitment_out(c: LotCommitment) -> dict:
    return {
        "id": c.id,
        "lot_code": c.lot_code,
        "workshop_id": c.workshop_id,
        "factory_id": c.factory_id,
        "material": c.material,
        "weight_kg": c.weight_kg,
        "unit_price_vnd": c.unit_price_vnd,
        "total_amount_vnd": c.total_amount_vnd,
        "status": c.status,
        "created_at": c.created_at.isoformat(),
    }


def _payment_out(p: FinancePayment) -> dict:
    return {
        "id": p.id,
        "lot_code": p.lot_code,
        "stage": p.stage,
        "amount_vnd": p.amount_vnd,
        "platform_fee_vnd": round(p.amount_vnd * 0.015),
        "transfer_content": f"PLASTCONNECT {p.lot_code} {p.stage}",
        "bank_bin": p.bank_bin,
        "account_no": p.account_no,
        "account_name": p.account_name,
        "qr_url": p.qr_url,
        "receipt_url": p.receipt_url or "",
        "factory_confirmed": bool(p.factory_confirmed),
        "workshop_confirmed": bool(p.workshop_confirmed),
        "webhook_matched": bool(p.webhook_matched),
        "status": p.status,
        "created_at": p.created_at.isoformat(),
    }


def _statement_out(s: PurchaseStatement) -> dict:
    return {
        "id": s.id,
        "workshop_id": s.workshop_id,
        "month": s.month,
        "purchase_date": s.purchase_date,
        "seller_name": s.seller_name,
        "material": s.material,
        "weight_kg": s.weight_kg,
        "total_amount": s.total_amount,
        "payment_method": s.payment_method,
        "non_cash_warning": s.non_cash_warning,
        "created_at": s.created_at.isoformat(),
    }


# ---------------------------------------------------------------------------
# Router (/api/v1/...)
# ---------------------------------------------------------------------------

router = APIRouter(prefix="/api/v1", tags=["finance-reports"])


@router.get("/trust-reports/commitments")
def list_commitments(
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(LotCommitment)
        .where(LotCommitment.user_id == u.id)
        .order_by(LotCommitment.id.desc())
    ).all()
    return [_commitment_out(r) for r in rows]


@router.post("/trust-reports/commitments")
def create_commitment(
    b: CommitmentCreateIn,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    lot_code = b.lot_code.strip().upper()
    if not lot_code:
        cnt = db.scalar(select(func.count(LotCommitment.id)).where(LotCommitment.user_id == u.id)) or 0
        lot_code = f"LOT-{b.material.upper()[:4]}-{cnt + 1:02d}"
    existing = db.scalar(select(LotCommitment).where(LotCommitment.lot_code == lot_code))
    if existing:
        if existing.user_id != u.id:
            lot_code = f"{lot_code}-{str(u.id)[:4].upper()}"
        else:
            raise HTTPException(409, f"Mã lô {lot_code} đã tồn tại")

    rec = LotCommitment(
        user_id=u.id,
        lot_code=lot_code,
        workshop_id=b.workshop_id.strip() or "WS-01",
        factory_id=b.factory_id.strip() or "FAC-01",
        material=b.material.strip().upper() or "PP",
        weight_kg=b.weight_kg,
        unit_price_vnd=b.unit_price_vnd,
        total_amount_vnd=round(b.weight_kg * b.unit_price_vnd),
        status="CONFIRMED",
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return _commitment_out(rec)


@router.get("/trust-reports/commitments/{lot_code}")
def get_commitment(
    lot_code: str,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    rec = db.scalar(
        select(LotCommitment).where(LotCommitment.user_id == u.id, LotCommitment.lot_code == lot_code)
    )
    if not rec:
        raise HTTPException(404, "Không tìm thấy cam kết lô")
    return _commitment_out(rec)


@router.patch("/trust-reports/commitments/{lot_code}/status")
def update_commitment_status(
    lot_code: str,
    b: CommitmentStatusPatch,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    rec = db.scalar(
        select(LotCommitment).where(LotCommitment.user_id == u.id, LotCommitment.lot_code == lot_code)
    )
    if not rec:
        raise HTTPException(404, "Không tìm thấy cam kết lô")
    rec.status = b.status.strip().upper()
    db.commit()
    db.refresh(rec)
    return _commitment_out(rec)


@router.post("/finance/settlement/calculate")
def calculate_settlement(
    b: SettlementCalcIn,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    adjs = db.scalars(
        select(FinanceAdjustment).where(
            FinanceAdjustment.user_id == u.id,
            FinanceAdjustment.lot_code == b.lot_code,
        )
    ).all()
    adj_sum = sum(a.delta_amount for a in adjs)
    net = max(0.0, b.total_amount_vnd - abs(adj_sum))
    adv = round(net * (b.advance_percent / 100.0))
    fin = round(net - adv)
    return {
        "lot_code": b.lot_code,
        "gross_amount_vnd": round(b.total_amount_vnd),
        "adjustment_vnd": round(abs(adj_sum)),
        "net_amount_vnd": round(net),
        "advance_percent": b.advance_percent,
        "final_percent": round(100 - b.advance_percent, 2),
        "advance_amount_vnd": adv,
        "final_amount_vnd": fin,
    }


@router.post("/finance/payments/vietqr")
def create_vietqr_payment(
    b: VietQrCreateIn,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    acc_no = b.account_no.strip() or "1029384756"
    acc_name = b.account_name.strip() or (u.name or u.email)
    info = quote(f"PLASTCONNECT {b.lot_code} {b.stage}")
    qr_url = (
        f"https://img.vietqr.io/image/{quote(b.bank_bin)}-{quote(acc_no)}-compact2.png"
        f"?amount={int(round(b.amount_vnd))}&addInfo={info}&accountName={quote(acc_name)}"
    )
    pay = FinancePayment(
        user_id=u.id,
        lot_code=b.lot_code.strip(),
        stage=b.stage,
        amount_vnd=round(b.amount_vnd),
        bank_bin=b.bank_bin,
        account_no=acc_no,
        account_name=acc_name,
        qr_url=qr_url,
        status="PENDING",
    )
    db.add(pay)
    db.commit()
    db.refresh(pay)
    return _payment_out(pay)


@router.get("/finance/payments/{lot_code}")
def get_lot_payments(
    lot_code: str,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(FinancePayment)
        .where(FinancePayment.user_id == u.id, FinancePayment.lot_code == lot_code)
        .order_by(FinancePayment.id.desc())
    ).all()
    return {"lot_code": lot_code, "payments": [_payment_out(r) for r in rows]}


@router.patch("/finance/payments/{payment_id}/mark-paid")
def mark_payment_paid(
    payment_id: int,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    pay = db.scalar(
        select(FinancePayment).where(FinancePayment.user_id == u.id, FinancePayment.id == payment_id)
    )
    if not pay:
        raise HTTPException(404, "Không tìm thấy giao dịch VietQR")
    pay.factory_confirmed = True
    pay.workshop_confirmed = True
    pay.status = "PAID"
    db.commit()
    db.refresh(pay)
    return _payment_out(pay)


@router.post("/finance/payments/{payment_id}/receipt")
def attach_payment_receipt(
    payment_id: int,
    b: PaymentReceiptIn,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    pay = db.scalar(
        select(FinancePayment).where(FinancePayment.user_id == u.id, FinancePayment.id == payment_id)
    )
    if not pay:
        raise HTTPException(404, "Không tìm thấy giao dịch VietQR")
    pay.receipt_url = b.receipt_url.strip()
    db.commit()
    db.refresh(pay)
    return _payment_out(pay)


@router.patch("/finance/payments/{payment_id}/confirm")
def confirm_payment_two_way(
    payment_id: int,
    b: PaymentConfirmIn,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    """Xác nhận 2 chiều: cả Nhà máy (đã chuyển) và Xưởng (đã nhận) mới khóa trạng thái PAID."""
    pay = db.scalar(
        select(FinancePayment).where(FinancePayment.user_id == u.id, FinancePayment.id == payment_id)
    )
    if not pay:
        raise HTTPException(404, "Không tìm thấy giao dịch VietQR")
    if b.side == "factory":
        pay.factory_confirmed = True
    else:
        pay.workshop_confirmed = True
    if pay.factory_confirmed and pay.workshop_confirmed:
        pay.status = "PAID"
    db.commit()
    db.refresh(pay)
    return _payment_out(pay)


@router.post("/finance/webhooks/bank")
def bank_balance_webhook(
    b: BankWebhookIn,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    """Webhook mẫu nhận biến động số dư ngân hàng / VietQR để tự động đối khớp mã lô."""
    import re
    m = re.search(r"PLASTCONNECT\s+([A-Z0-9_-]+)\s+(ADV|FIN)", b.content.upper())
    if not m:
        raise HTTPException(400, "Không tìm thấy mã lô hợp lệ dạng 'PLASTCONNECT <MÃ_LÔ> <ADV|FIN>' trong nội dung CK")
    lot_code, stage = m.group(1), m.group(2)
    pay = db.scalars(
        select(FinancePayment)
        .where(
            FinancePayment.user_id == u.id,
            FinancePayment.lot_code == lot_code,
            FinancePayment.stage == stage,
        )
        .order_by(FinancePayment.id.desc())
    ).first()
    if not pay:
        raise HTTPException(404, f"Không tìm thấy giao dịch VietQR khớp mã {lot_code} ({stage})")
    if b.amount_vnd + 1 < pay.amount_vnd:
        raise HTTPException(400, f"Số tiền webhook ({int(b.amount_vnd)}) nhỏ hơn số tiền cần thanh toán ({int(pay.amount_vnd)})")
    pay.webhook_matched = True
    pay.factory_confirmed = True
    pay.workshop_confirmed = True
    pay.status = "PAID"
    db.commit()
    db.refresh(pay)
    return {"matched": True, "reference": b.reference, "payment": _payment_out(pay)}


@router.post("/finance/reconciliation/adjustments")
def create_adjustment(
    b: AdjustmentIn,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    adj = FinanceAdjustment(
        user_id=u.id,
        lot_code=b.lot_code.strip(),
        adjustment_type=b.adjustment_type.strip(),
        reason=b.reason.strip(),
        delta_kg=b.delta_kg,
        delta_amount=b.delta_amount,
        note=b.note.strip(),
    )
    db.add(adj)
    db.commit()
    db.refresh(adj)
    return {
        "id": adj.id,
        "lot_code": adj.lot_code,
        "adjustment_type": adj.adjustment_type,
        "reason": adj.reason,
        "delta_kg": adj.delta_kg,
        "delta_amount": adj.delta_amount,
        "note": adj.note,
        "created_at": adj.created_at.isoformat(),
    }


@router.post("/finance/reconciliation/evaluate")
def evaluate_reconciliation(
    b: ReconciliationEvalIn,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    commit = db.scalar(
        select(LotCommitment).where(LotCommitment.user_id == u.id, LotCommitment.lot_code == b.lot_code)
    )
    qc_count = db.scalar(
        select(func.count(auth.QcRecord.id)).where(
            auth.QcRecord.user_id == u.id,
            auth.QcRecord.batch_code == b.lot_code,
        )
    ) or 0
    pays = db.scalars(
        select(FinancePayment).where(FinancePayment.user_id == u.id, FinancePayment.lot_code == b.lot_code)
    ).all()
    cash_warns = db.scalar(
        select(func.count(PurchaseStatement.id)).where(
            PurchaseStatement.user_id == u.id,
            PurchaseStatement.workshop_id == b.workshop_id,
            PurchaseStatement.non_cash_warning.is_(True),
        )
    ) or 0

    f1 = bool(commit)
    f2 = qc_count > 0
    f3 = len(pays) > 0
    f4 = cash_warns == 0
    flags = [
        {"flag": "1_COMMITMENT", "label": "Cam kết lô & khối lượng", "ok": f1},
        {"flag": "2_QC_GPS", "label": "Camera QC & định vị GPS", "ok": f2},
        {"flag": "3_VIETQR_SPLIT", "label": "Thanh toán tách ADV/FIN VietQR", "ok": f3},
        {"flag": "4_TT133_COMPLIANCE", "label": "Bảng kê TT133 (không vượt ngưỡng tiền mặt 5tr)", "ok": f4},
    ]
    passed = sum(1 for x in flags if x["ok"])
    overall = "PASSED" if passed == 4 else ("NEED_REVIEW" if passed >= 2 else "FLAGGED")

    rec = ReconciliationRecord(
        user_id=u.id,
        lot_code=b.lot_code,
        workshop_id=b.workshop_id,
        factory_id=b.factory_id,
        status=overall,
        flags_json=json.dumps(flags, ensure_ascii=False),
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return {
        "id": rec.id,
        "lot_code": rec.lot_code,
        "status": rec.status,
        "passed_flags": passed,
        "flags": flags,
        "evaluated_at": rec.evaluated_at.isoformat(),
    }


@router.get("/finance/reconciliation/{lot_code}/history")
def reconciliation_history(
    lot_code: str,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    adjs = db.scalars(
        select(FinanceAdjustment)
        .where(FinanceAdjustment.user_id == u.id, FinanceAdjustment.lot_code == lot_code)
        .order_by(FinanceAdjustment.id.desc())
    ).all()
    evals = db.scalars(
        select(ReconciliationRecord)
        .where(ReconciliationRecord.user_id == u.id, ReconciliationRecord.lot_code == lot_code)
        .order_by(ReconciliationRecord.id.desc())
    ).all()
    return {
        "lot_code": lot_code,
        "adjustments": [
            {
                "id": a.id,
                "adjustment_type": a.adjustment_type,
                "reason": a.reason,
                "delta_kg": a.delta_kg,
                "delta_amount": a.delta_amount,
                "note": a.note,
                "created_at": a.created_at.isoformat(),
            }
            for a in adjs
        ],
        "evaluations": [
            {
                "id": e.id,
                "status": e.status,
                "flags": json.loads(e.flags_json or "[]"),
                "evaluated_at": e.evaluated_at.isoformat(),
            }
            for e in evals
        ],
    }


@router.get("/trust-reports/purchase-statements")
def list_statements(
    workshop_id: str = Query("WS-01"),
    month: str = Query(""),
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    q = select(PurchaseStatement).where(
        PurchaseStatement.user_id == u.id,
        PurchaseStatement.workshop_id == workshop_id,
    )
    if month:
        q = q.where(PurchaseStatement.month == month)
    rows = db.scalars(q.order_by(PurchaseStatement.id.desc())).all()
    return [_statement_out(r) for r in rows]


@router.post("/trust-reports/purchase-statements")
def create_statement(
    b: StatementCreateIn,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    month_val = b.month.strip() or b.purchase_date[:7]
    method = b.payment_method.strip().upper() or "BANK_TRANSFER"
    warn = False
    if method == "CASH":
        prev_cash = db.scalar(
            select(func.coalesce(func.sum(PurchaseStatement.total_amount), 0.0)).where(
                PurchaseStatement.user_id == u.id,
                PurchaseStatement.workshop_id == b.workshop_id,
                PurchaseStatement.purchase_date == b.purchase_date,
                PurchaseStatement.seller_name == b.seller_name.strip(),
                PurchaseStatement.payment_method == "CASH",
            )
        ) or 0.0
        warn = (prev_cash + b.total_amount) >= 5_000_000

    rec = PurchaseStatement(
        user_id=u.id,
        workshop_id=b.workshop_id.strip() or "WS-01",
        month=month_val,
        purchase_date=b.purchase_date.strip(),
        seller_name=b.seller_name.strip(),
        material=b.material.strip().upper() or "PP",
        weight_kg=b.weight_kg,
        total_amount=b.total_amount,
        payment_method=method,
        non_cash_warning=warn,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return _statement_out(rec)


@router.delete("/trust-reports/purchase-statements/{stmt_id}")
def delete_statement(
    stmt_id: int,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    rec = db.scalar(
        select(PurchaseStatement).where(PurchaseStatement.user_id == u.id, PurchaseStatement.id == stmt_id)
    )
    if not rec:
        raise HTTPException(404, "Không tìm thấy dòng bảng kê")
    db.delete(rec)
    db.commit()
    return {"ok": True}


@router.get("/trust-reports/reports/monthly")
def monthly_report(
    workshop_id: str = Query("WS-01"),
    month: str = Query(""),
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    q = select(PurchaseStatement).where(
        PurchaseStatement.user_id == u.id,
        PurchaseStatement.workshop_id == workshop_id,
    )
    if month:
        q = q.where(PurchaseStatement.month == month)
    rows = db.scalars(q).all()
    paid_rows = db.scalars(
        select(FinancePayment).where(
            FinancePayment.user_id == u.id,
            FinancePayment.status == "PAID",
        )
    ).all()
    m_val = month or datetime.now().strftime("%Y-%m")
    paid_in_month = [p for p in paid_rows if p.created_at.strftime("%Y-%m") == m_val]
    paid_total = round(sum(p.amount_vnd for p in paid_in_month))
    stmt_total = round(sum(r.total_amount for r in rows))
    fee_base = paid_total if paid_total > 0 else stmt_total
    return {
        "workshop_id": workshop_id,
        "month": m_val,
        "total_statements": len(rows),
        "total_weight_kg": round(sum(r.weight_kg for r in rows), 2),
        "total_amount_vnd": stmt_total,
        "paid_amount_vnd": paid_total,
        "platform_fee_rate": 0.015,
        "platform_fee_vnd": round(fee_base * 0.015),
        "cash_amount_vnd": round(sum(r.total_amount for r in rows if r.payment_method == "CASH")),
        "transfer_amount_vnd": round(sum(r.total_amount for r in rows if r.payment_method != "CASH")),
        "non_cash_warning_count": sum(1 for r in rows if r.non_cash_warning),
    }


@router.get("/trust-reports/exports/tt133-excel")
def export_tt133_excel(
    workshop_id: str = Query("WS-01"),
    month: str = Query(""),
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    m = month or datetime.now().strftime("%Y-%m")
    rows_db = db.scalars(
        select(PurchaseStatement)
        .where(
            PurchaseStatement.user_id == u.id,
            PurchaseStatement.workshop_id == workshop_id,
            PurchaseStatement.month == m,
        )
        .order_by(PurchaseStatement.purchase_date.asc(), PurchaseStatement.id.asc())
    ).all()

    sheet_rows: list[list[object]] = [
        ["BANG KE THU MUA HANG HOA MUA VAO (MAU 01/TNDN - TT133)"],
        [f"Don vi: {u.name or u.email}", f"Ma xuong: {workshop_id}", f"Ky bao cao: {m}"],
        [],
        ["STT", "Ngay thu mua", "Nguoi ban / Vua", "Loai nhua", "Khoi luong (kg)", "Thanh tien (VND)", "Hinh thuc TT", "Canh bao >= 5tr tien mat"],
    ]
    for idx, r in enumerate(rows_db, start=1):
        sheet_rows.append([
            idx,
            r.purchase_date,
            r.seller_name,
            r.material,
            r.weight_kg,
            r.total_amount,
            "Tien mat" if r.payment_method == "CASH" else "Chuyen khoan",
            "CAN CHUYEN KHOAN" if r.non_cash_warning else "Hop le",
        ])
    sheet_rows.append([])
    sheet_rows.append([
        "TONG CONG",
        "",
        f"{len(rows_db)} dong",
        "",
        round(sum(r.weight_kg for r in rows_db), 2),
        round(sum(r.total_amount for r in rows_db)),
        "",
        "",
    ])

    xlsx_data = build_xlsx_bytes(f"TT133_{m}", sheet_rows)
    fname = f"TT133_{workshop_id}_{m}.xlsx"
    return Response(
        content=xlsx_data,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/trust-reports/credit-profile/{workshop_id}")
def get_credit_profile(
    workshop_id: str,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    commits = db.scalars(
        select(LotCommitment).where(LotCommitment.user_id == u.id)
    ).all()
    stmts = db.scalars(
        select(PurchaseStatement).where(PurchaseStatement.user_id == u.id)
    ).all()
    months = {s.month for s in stmts if s.month} | {c.created_at.strftime("%Y-%m") for c in commits}
    total_kg = sum(c.weight_kg for c in commits) + sum(s.weight_kg for s in stmts)
    total_vnd = sum(c.total_amount_vnd for c in commits) + sum(s.total_amount for s in stmts)

    consent_row = db.scalar(
        select(CreditConsent).where(CreditConsent.user_id == u.id, CreditConsent.workshop_id == workshop_id)
    )
    return {
        "workshop_id": workshop_id,
        "months_completed": len(months),
        "eligible": len(months) >= 5,
        "total_volume_kg": round(total_kg, 2),
        "total_value_vnd": round(total_vnd),
        "consent_granted": bool(consent_row.consent_granted) if consent_row else False,
    }


@router.patch("/trust-reports/credit-profile/{workshop_id}/consent")
def toggle_credit_consent(
    workshop_id: str,
    b: ConsentPatchIn,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    row = db.scalar(
        select(CreditConsent).where(CreditConsent.user_id == u.id, CreditConsent.workshop_id == workshop_id)
    )
    if not row:
        row = CreditConsent(user_id=u.id, workshop_id=workshop_id, consent_granted=b.consent_granted)
        db.add(row)
    else:
        row.consent_granted = b.consent_granted
        row.updated_at = utcnow()
    db.commit()
    return get_credit_profile(workshop_id, u, db)


# ---------------------------------------------------------------------------
# Kỳ gom (Collection Cycles) & Nhà máy (Organizations)
# ---------------------------------------------------------------------------

class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(index=True)
    name: Mapped[str] = mapped_column(String(160))
    organization_type: Mapped[str] = mapped_column(String(32), default="FACTORY")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CollectionCycle(Base):
    __tablename__ = "collection_cycles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(index=True)
    factory_id: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(160))
    plastic_type: Mapped[str] = mapped_column(String(32), default="HDPE")
    product_form: Mapped[str] = mapped_column(String(32), default="FLAKE")
    required_quantity: Mapped[float] = mapped_column(Float, default=0.0)
    unit_price: Mapped[float] = mapped_column(Float, default=0.0)
    delivery_deadline: Mapped[str] = mapped_column(String(40), default="")
    status: Mapped[str] = mapped_column(String(24), default="OPEN")
    opened_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class OrgCreateIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    organization_type: str = Field("FACTORY", max_length=32)
    auto_verify: bool = True


class CycleQuickCreateIn(BaseModel):
    factory_id: int
    name: str = Field(..., min_length=1, max_length=160)
    plastic_type: str = Field("HDPE", max_length=32)
    product_form: str = Field("FLAKE", max_length=32)
    required_quantity: float = Field(gt=0)
    unit_price: float = Field(ge=0)
    delivery_deadline: str = Field("", max_length=40)
    auto_open: bool = True


campaigns_router = APIRouter(tags=["collection-cycles"])


@campaigns_router.get("/organizations/")
def list_organizations(
    organization_type: str = Query(""),
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    q = select(Organization).where(Organization.user_id == u.id)
    if organization_type:
        q = q.where(Organization.organization_type == organization_type.upper())
    rows = db.scalars(q.order_by(Organization.id.desc())).all()
    return [{"id": r.id, "name": r.name, "organization_type": r.organization_type} for r in rows]


@campaigns_router.post("/organizations/")
def create_organization(
    b: OrgCreateIn,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    org = Organization(
        user_id=u.id,
        name=b.name.strip(),
        organization_type=b.organization_type.strip().upper() or "FACTORY",
    )
    db.add(org)
    db.commit()
    db.refresh(org)
    return {"id": org.id, "name": org.name, "organization_type": org.organization_type}


def _cycle_out(c: CollectionCycle) -> dict:
    return {
        "id": c.id,
        "name": c.name,
        "status": c.status,
        "opened_at": c.opened_at.isoformat() if c.opened_at else None,
        "order": {
            "id": c.id,
            "plastic_type": c.plastic_type,
            "product_form": c.product_form,
            "required_quantity": c.required_quantity,
            "unit_price": c.unit_price,
            "delivery_deadline": c.delivery_deadline,
            "status": c.status,
        },
    }


@campaigns_router.get("/collection-cycles/")
def list_cycles(
    status: str = Query(""),
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    q = select(CollectionCycle).where(CollectionCycle.user_id == u.id)
    if status:
        q = q.where(CollectionCycle.status == status.upper())
    rows = db.scalars(q.order_by(CollectionCycle.id.desc())).all()
    return [_cycle_out(r) for r in rows]


@campaigns_router.post("/collection-cycles/quick-create")
def quick_create_cycle(
    b: CycleQuickCreateIn,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    now = utcnow()
    cyc = CollectionCycle(
        user_id=u.id,
        factory_id=b.factory_id,
        name=b.name.strip(),
        plastic_type=b.plastic_type.strip().upper(),
        product_form=b.product_form.strip().upper(),
        required_quantity=b.required_quantity,
        unit_price=b.unit_price,
        delivery_deadline=b.delivery_deadline,
        status="OPEN" if b.auto_open else "DRAFT",
        opened_at=now if b.auto_open else None,
    )
    db.add(cyc)
    db.commit()
    db.refresh(cyc)
    return _cycle_out(cyc)


@campaigns_router.post("/collection-cycles/{cycle_id}/open")
def open_cycle(
    cycle_id: int,
    u: auth.User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    cyc = db.scalar(
        select(CollectionCycle).where(CollectionCycle.user_id == u.id, CollectionCycle.id == cycle_id)
    )
    if not cyc:
        raise HTTPException(404, "Không tìm thấy kỳ gom")
    cyc.status = "OPEN"
    cyc.opened_at = utcnow()
    db.commit()
    db.refresh(cyc)
    return _cycle_out(cyc)

