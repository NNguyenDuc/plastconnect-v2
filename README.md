# PLASTCONNECT

**PLASTCONNECT** is a B2B web/PWA platform that directly connects **Recycling Factories**, **Collection Workshops**, and **Satellite Depots** to consolidate recycled plastic volume (HDPE, PP, PET), standardize remote quality control (QC) with GPS-stamped media, and manage transparent zero-custody VietQR settlements and TT133 accounting reports.

- **Live App:** https://plastconnect-v2.onrender.com/app/
- **API Docs (Swagger):** https://plastconnect-v2.onrender.com/docs
- **Health Check:** https://plastconnect-v2.onrender.com/health
- **Status:** Feature-complete MVP (paused/closed for current phase)

---

## Key Features

### 1. Authentication & Per-Account Isolation
- **Email + Password Registration & Login** with JWT (`HS256`) session persistence.
- **6-Digit Email Verification** via HTTPS webhook (`EMAIL_WEBHOOK_URL` — Google Apps Script for real Gmail delivery on Render Free) or standard SMTP (`SMTP_USER` / `SMTP_PASS`).
- **Forgot / Reset Password** flow with expiring 6-digit codes.
- **Clean Fresh Accounts:** Every newly registered account starts with zero demo/junk data. All profiles, media records, listings, batches, collection cycles, commitments, payments, and TT133 statements are strictly isolated per user.
- **Role-Based Access:** `FACTORY`, `WORKSHOP`, `DEPOT`, and `ADMIN` (user management table).

### 2. Mobile Camera QC, GPS Watermarking & Offline Sync
- **Direct Camera Capture:** Photo capture and video recording (**up to 60 seconds**, `m:ss` timer) with rear/front camera toggle.
- **Native Fallback & File Upload:** Supports native phone camera capture and direct video file upload (`Tải file video lên`, `.mp4`/`.webm`/`.mov` up to 25 MB).
- **Real GPS & Address Watermark:** High-accuracy `watchPosition` (`maximumAge: 0`) with reverse geocoding; burns timestamp, coordinates, accuracy, and batch code onto captured photos.
- **Offline Cache & Auto-Sync (`IndexedDB`):** When 4G/Wi-Fi drops in rural workshops, captured photos/videos and GPS metadata are stored locally in `plastconnect_offline_qc` and automatically uploaded once connectivity returns (plus a manual **Đồng bộ ngay** button).
- **Persistent Media History:** Uploaded files are served via `/qc/media/{filename}` with direct Google Maps links.

### 3. GPS Radius Map & Operations
- **Yard Scanner:** Scans registered yards (`GET /yards`) by radius (5–50 km) and material filter, calculates real distances, and integrates with **Google Maps**.
- **Listings (`GET/POST/DELETE /listings`) & Batches (`GET/POST/PATCH /batches`):** Create and manage buy/sell listings, split orders, and batch statuses.
- **Collection Cycles & Factories (`GET/POST /organizations/`, `/collection-cycles/`):** Dedicated tab to register factories, create collection cycles, and open cycles for sourcing.

### 4. Finance, VietQR Zero-Custody, Reconciliation & TT133 Reports
- **Lot Commitments:** Track plastic type (`PP`, `HDPE`, `PET`), weight (kg), unit price, and total value.
- **Settlement Split (85–90% / 10–15%) & Real VietQR:** Automatically calculates advance (`ADV`) and final (`FIN`) amounts after adjustments and generates real `img.vietqr.io` QR codes with unique transfer content (`PLASTCONNECT <LOT_CODE> <ADV|FIN>`).
- **Two-Layer Payment Verification:**
  1. **MVP 2-Way Confirmation & Receipt Upload:** Attach transfer receipt images (`/finance/payments/{id}/receipt`); status locks to `PAID` only after both **Factory (`Đã chuyển`)** and **Workshop (`Đã nhận`)** confirm (`/finance/payments/{id}/confirm`).
  2. **Bank Balance Webhook:** `POST /api/v1/finance/webhooks/bank` matches transfer content (`PLASTCONNECT <LOT_CODE> <ADV|FIN>`) and auto-marks `PAID`.
- **1.5% Platform Fee:** Automatically computed per VietQR transaction and aggregated in monthly reports (`GET /api/v1/trust-reports/reports/monthly`).
- **4-Flag Reconciliation:** Evaluates Commitment, QC/GPS Media, VietQR Settlement, and TT133 Non-Cash Compliance (`< 5,000,000 VND` cash warning).
- **TT133 Purchase Statements & Real Excel (`.xlsx`) Export:** Pure-Python OOXML `.xlsx` generator (`GET /api/v1/trust-reports/exports/tt133-excel`) requiring no external Excel libraries.
- **5-Month Credit Profile & Consent:** Tracks active months, volume, value, and toggleable sharing consent.

---

## Tech Stack

- **Frontend / PWA:** Single-file responsive web app (`web/index.html`, mirrored to `index.html`), Tailwind CSS, Lucide Icons, Service Worker (`sw.js` cache `plastconnect-v4`), `manifest.webmanifest`.
- **Backend:** Python 3.12+, **FastAPI**, **SQLAlchemy 2.0+**, **PyJWT**, `uvicorn`.
- **Database:** **PostgreSQL** (`psycopg[binary]`) on Neon.tech for production, **SQLite** (`plastconnect.db`) for local development.
- **Email Delivery:** Google Apps Script HTTPS Webhook (`EMAIL_WEBHOOK_URL`) or SMTP.

---

## Project Structure

```text
plastconnect_app/
├── main.py                # FastAPI entrypoint, CORS, router mounting, static /app/
├── db.py                  # SQLite/PostgreSQL engine & auto schema migration
├── auth.py                # Email+Password auth, profile PATCH, QC upload/records, yards, listings, batches, admin
├── finance.py             # Commitments, VietQR, 2-way confirm, receipt, webhook, 4-flag recon, TT133 .xlsx, cycles
├── xem_database.py        # CLI inspector for local SQLite database
├── test_auth.py           # Automated pytest suite (14 tests)
├── requirements.txt       # Python dependencies
├── chay.sh / chay.bat     # Local launch scripts (Linux/macOS & Windows)
├── web/                   # PWA frontend served at /app/
│   ├── index.html
│   ├── sw.js
│   └── manifest.webmanifest
├── index.html             # Mirror of web/index.html
└── sw.js                  # Mirror of web/sw.js
```

---

## Environment Variables

| Variable | Required | Description |
| :--- | :---: | :--- |
| `JWT_SECRET` | Yes | Secret key (32+ chars) for signing JWT tokens |
| `DATABASE_URL` | Prod | PostgreSQL URL (e.g., Neon.tech). Defaults to local `plastconnect.db` |
| `EMAIL_WEBHOOK_URL` | Recommended | Google Apps Script Web App URL to send Gmail verification codes over HTTPS |
| `EMAIL_DEV_MODE` | No | Set to `1` only for local testing (returns OTP in response) |
| `SMTP_USER` / `SMTP_PASS` | No | Optional SMTP credentials (alternative to `EMAIL_WEBHOOK_URL`) |
| `ADMIN_EMAILS` | No | Comma-separated emails granted `ADMIN` role on signup |
| `CORS_ORIGINS` | No | Allowed CORS origins (default: `http://localhost:5500`) |

---

## Local Setup & Testing

```bash
# 1. Start the app locally
./chay.sh        # Linux / macOS
# or chay.bat    # Windows

# 2. Run automated tests
python3 -m pytest -v

# 3. Inspect local SQLite database
python3 xem_database.py
```

Open `http://localhost:8000/app/` in your browser.

---

## Deployment (24/7 Free Stack)

- **Hosting:** [Render](https://render.com) Web Service
  - Build Command: `pip install -r requirements.txt`
  - Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
- **Persistent Database:** [Neon.tech](https://neon.tech) PostgreSQL (`DATABASE_URL`)
- **Keep-Alive:** [UptimeRobot](https://uptimerobot.com) polling `/health` every 5 minutes
- **Email:** [Google Apps Script](https://script.google.com) Web App (`EMAIL_WEBHOOK_URL`)

---

## Note on Current Project Closure

All core flows (authentication, Gmail verification, persistent Neon PostgreSQL storage, 60s camera/GPS capture with offline sync, Google Maps integration, listings/batches/collection cycles, VietQR 2-way confirmation with receipt upload, bank webhook, 1.5% monthly fee, and TT133 `.xlsx` export) are implemented and verified with **14/14 passing backend tests**.