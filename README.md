# EMRAN E. S. P — Production Website & Admin Dashboard

Full-stack responsive website for **EMRAN E. S. P** (Al Jubayl, Eastern Province, Saudi Arabia) with dynamic SQLite-backed Contact Settings, protected Admin Dashboard, PDF management, click analytics, audit logs, and soft delete/undo.

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 generate_seed_pdf.py
export ADMIN_USERNAME=admin
export ADMIN_PASSWORD="YourStrongPasswordHere!"
export COOKIE_SECURE=false   # Set to true behind HTTPS in production
uvicorn app:app --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000`.

## Verified Seed Contact Data
- **WhatsApp**: `https://wa.me/message/MRKMGN3ECGBVC1` (Mode: Direct URL, Visible: `true`)
- **Phone**: `+966571949220` (Mode: E.164, Visible: `true`)
- **Email**: `emranesp10@gmail.com` (Visible: `true`)
- **Facebook**: `https://www.facebook.com/share/1A1KTc5bPc/` (Visible: `true`)
- **Instagram / LinkedIn / TikTok / YouTube**: Empty by default (Hidden until URL is saved)
- **Location**: Al Jubayl, Eastern Province, Saudi Arabia
- **Timezone**: `Asia/Riyadh (UTC+03:00)`

## Security Controls
- Memory-hard `scrypt` password hashing (configurable `argon2-cffi` / `bcrypt` upgradeable)
- `HttpOnly`, `SameSite=Lax`, and configurable `Secure` session cookies
- Server-side login rate limiting (5 failed attempts triggers 15-minute lockout)
- Mandatory server-side session verification on all `/api/admin/*` routes (`401` if unauthenticated)
- Strict `https://` URL validation (blocks `javascript:`, `data:`, `vbscript:`, `http://`)
- E.164 phone and strict email validation (client + server)
- Public contact form honeypot field + IP-based rate limiting
- Audit Log for Contact Settings, Custom Links, PDF uploads, and Soft Delete / Undo
- PDF upload restricted to `application/pdf` MIME + `%PDF-` signature, max 5 MB

## Run Automated QA Tests

```bash
python3 qa_test.py
```
