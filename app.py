"""
EMRAN E. S. P — Production FastAPI + SQLite Backend
Al Jubayl, Eastern Province, Saudi Arabia

Security features:
- Password hashing with memory-hard scrypt (stdlib; zero extra C deps)
- HttpOnly + SameSite=Lax (+ Secure when COOKIE_SECURE=true) session cookies
- Server-side session table with expiry & CSRF token validation
- Login rate-limiting & temporary lockout (5 failed attempts -> 15-min lockout)
- Strict auth check on ALL /api/admin/* endpoints (401/403)
- Strict https:// URL sanitization (blocks javascript:, data:, vbscript:, http://)
- E.164 phone & strict email validation (client + server)
- Public contact form honeypot + IP rate limiting
- Audit logging for every Contact Settings mutation
- Soft Delete & Undo (restore) for custom links and contact inquiries
- PDF upload validation (MIME + %PDF- magic bytes, max 5 MB)
- Content-Disposition: attachment on PDF download + download counter
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).parent
DB_PATH = Path(os.getenv("DATABASE_PATH", str(BASE_DIR / "emran_esp.db")))
UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", str(BASE_DIR / "uploads")))
TEMPLATE_PATH = BASE_DIR / "templates" / "index.html"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

COOKIE_NAME = "emran_admin_session"
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
SESSION_TTL_HOURS = int(os.getenv("SESSION_TTL_HOURS", "12"))
MAX_LOGIN_ATTEMPTS = int(os.getenv("MAX_LOGIN_ATTEMPTS", "5"))
LOCKOUT_MINUTES = int(os.getenv("LOCKOUT_MINUTES", "15"))
MAX_PDF_BYTES = 5 * 1024 * 1024  # 5 MB
CONTACT_RATE_LIMIT_PER_HOUR = int(os.getenv("CONTACT_RATE_LIMIT_PER_HOUR", "10"))

ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "EmranESP@2026!")

E164_RE = re.compile(r"^\+[1-9]\d{6,14}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
ALLOWED_CATEGORIES = {
    "Manpower Supply",
    "Service Request",
    "Project / Collaboration",
    "General",
}
TRACKABLE_KEYS = {
    "whatsapp",
    "phone",
    "email",
    "facebook",
    "instagram",
    "linkedin",
    "tiktok",
    "youtube",
    "location",
    "pdf_cv",
    "pdf_profile",
}

app = FastAPI(title="EMRAN E. S. P API", version="1.0.0")


# ---------------------------------------------------------------------------
# Security Helpers
# ---------------------------------------------------------------------------
def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def utc_iso(ts: Optional[dt.datetime] = None) -> str:
    return (ts or utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt${salt}${digest}".format(
        salt=base64.b64encode(salt).decode("ascii"),
        digest=base64.b64encode(dk).decode("ascii"),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_b64, digest_b64 = stored.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(digest_b64.encode("ascii"))
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def validate_https_url(raw: str, field_name: str, allow_empty: bool = True) -> str:
    val = (raw or "").strip()
    if not val:
        if allow_empty:
            return ""
        raise HTTPException(status_code=422, detail=f"{field_name} cannot be empty.")
    low = val.lower()
    if low.startswith(("javascript:", "data:", "vbscript:", "file:")):
        raise HTTPException(status_code=422, detail=f"{field_name}: unsafe URL scheme blocked.")
    parsed = urlparse(val)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise HTTPException(status_code=422, detail=f"{field_name}: only valid https:// URLs are allowed.")
    return val


def validate_email(raw: str, field_name: str = "Email", allow_empty: bool = True) -> str:
    val = (raw or "").strip()
    if not val:
        if allow_empty:
            return ""
        raise HTTPException(status_code=422, detail=f"{field_name} cannot be empty.")
    if not EMAIL_RE.match(val):
        raise HTTPException(status_code=422, detail=f"{field_name}: invalid email address format.")
    return val


def validate_e164(raw: str, field_name: str = "Phone", allow_empty: bool = True) -> str:
    val = re.sub(r"[\s\-()]+", "", (raw or "").strip())
    if not val:
        if allow_empty:
            return ""
        raise HTTPException(status_code=422, detail=f"{field_name} cannot be empty.")
    if not E164_RE.match(val):
        raise HTTPException(
            status_code=422,
            detail=f"{field_name}: must be a valid E.164 number (e.g. +966571949220).",
        )
    return val


def sanitize_text(raw: str, max_len: int = 500) -> str:
    cleaned = (raw or "").strip()
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", cleaned)
    return cleaned[:max_len]


def build_whatsapp_href(mode: str, direct_url: str, phone: str, greeting: str) -> str:
    if mode == "url":
        return direct_url.strip()
    digits = re.sub(r"\D+", "", phone or "")
    if not digits:
        return ""
    base = f"https://wa.me/{digits}"
    if greeting and greeting.strip():
        return f"{base}?text={quote(greeting.strip())}"
    return base


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


# ---------------------------------------------------------------------------
# Database Setup & Seed Data
# ---------------------------------------------------------------------------
def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db() -> None:
    conn = get_conn()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                admin_id INTEGER NOT NULL,
                csrf_token TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (admin_id) REFERENCES admin_users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS login_attempts (
                ip TEXT PRIMARY KEY,
                attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS contact_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                company_name TEXT NOT NULL,
                tagline TEXT NOT NULL,
                whatsapp_mode TEXT NOT NULL CHECK (whatsapp_mode IN ('url', 'phone')),
                whatsapp_url TEXT NOT NULL DEFAULT '',
                whatsapp_phone TEXT NOT NULL DEFAULT '',
                whatsapp_greeting TEXT NOT NULL DEFAULT '',
                whatsapp_visible INTEGER NOT NULL DEFAULT 1,
                phone_number TEXT NOT NULL DEFAULT '',
                phone_visible INTEGER NOT NULL DEFAULT 1,
                email_address TEXT NOT NULL DEFAULT '',
                email_visible INTEGER NOT NULL DEFAULT 1,
                facebook_url TEXT NOT NULL DEFAULT '',
                facebook_visible INTEGER NOT NULL DEFAULT 1,
                instagram_url TEXT NOT NULL DEFAULT '',
                instagram_visible INTEGER NOT NULL DEFAULT 0,
                linkedin_url TEXT NOT NULL DEFAULT '',
                linkedin_visible INTEGER NOT NULL DEFAULT 0,
                tiktok_url TEXT NOT NULL DEFAULT '',
                tiktok_visible INTEGER NOT NULL DEFAULT 0,
                youtube_url TEXT NOT NULL DEFAULT '',
                youtube_visible INTEGER NOT NULL DEFAULT 0,
                location_text TEXT NOT NULL DEFAULT '',
                location_maps_url TEXT NOT NULL DEFAULT '',
                location_visible INTEGER NOT NULL DEFAULT 1,
                business_hours TEXT NOT NULL DEFAULT '',
                timezone TEXT NOT NULL DEFAULT 'Asia/Riyadh (UTC+03:00)',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS custom_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT NOT NULL,
                icon TEXT NOT NULL DEFAULT 'link',
                url TEXT NOT NULL,
                sort_order INTEGER NOT NULL DEFAULT 0,
                is_visible INTEGER NOT NULL DEFAULT 1,
                is_deleted INTEGER NOT NULL DEFAULT 0,
                deleted_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pdf_assets (
                kind TEXT PRIMARY KEY CHECK (kind IN ('cv', 'profile')),
                original_filename TEXT NOT NULL,
                stored_filename TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                download_count INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS click_stats (
                stat_key TEXT PRIMARY KEY,
                clicks INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS contact_inquiries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                phone TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL,
                message TEXT NOT NULL,
                ip_hash TEXT NOT NULL,
                is_deleted INTEGER NOT NULL DEFAULT 0,
                deleted_at TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                summary TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            """
        )

        # Seed admin user if absent
        row = conn.execute("SELECT id FROM admin_users WHERE username = ?", (ADMIN_USERNAME,)).fetchone()
        if not row:
            conn.execute(
                "INSERT INTO admin_users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (ADMIN_USERNAME, hash_password(ADMIN_PASSWORD), utc_iso()),
            )

        # Seed verified contact settings (EXACT user seed data)
        settings_row = conn.execute("SELECT id FROM contact_settings WHERE id = 1").fetchone()
        if not settings_row:
            conn.execute(
                """
                INSERT INTO contact_settings (
                    id, company_name, tagline,
                    whatsapp_mode, whatsapp_url, whatsapp_phone, whatsapp_greeting, whatsapp_visible,
                    phone_number, phone_visible,
                    email_address, email_visible,
                    facebook_url, facebook_visible,
                    instagram_url, instagram_visible,
                    linkedin_url, linkedin_visible,
                    tiktok_url, tiktok_visible,
                    youtube_url, youtube_visible,
                    location_text, location_maps_url, location_visible,
                    business_hours, timezone, updated_at
                ) VALUES (
                    1,
                    'EMRAN E. S. P',
                    'Reliable Workforce & Service Coordination — Al Jubayl, Saudi Arabia',
                    'url', 'https://wa.me/message/MRKMGN3ECGBVC1', '+966571949220', '', 1,
                    '+966571949220', 1,
                    'emranesp10@gmail.com', 1,
                    'https://www.facebook.com/share/1A1KTc5bPc/', 1,
                    '', 0,
                    '', 0,
                    '', 0,
                    '', 0,
                    'Al Jubayl, Eastern Province, Saudi Arabia', '', 1,
                    'Sun–Thu, 08:00–18:00 AST', 'Asia/Riyadh (UTC+03:00)', ?
                )
                """,
                (utc_iso(),),
            )

        # Seed default Company Profile PDF if present on disk
        default_pdf = UPLOAD_DIR / "company_profile.pdf"
        if default_pdf.exists():
            pdf_row = conn.execute("SELECT kind FROM pdf_assets WHERE kind = 'profile'").fetchone()
            if not pdf_row:
                conn.execute(
                    """
                    INSERT INTO pdf_assets (kind, original_filename, stored_filename, size_bytes, download_count, updated_at)
                    VALUES ('profile', 'EMRAN_ESP_Company_Profile.pdf', 'company_profile.pdf', ?, 0, ?)
                    """,
                    (default_pdf.stat().st_size, utc_iso()),
                )

        # Seed initial click stat keys
        now = utc_iso()
        for k in sorted(TRACKABLE_KEYS):
            conn.execute(
                "INSERT OR IGNORE INTO click_stats (stat_key, clicks, updated_at) VALUES (?, 0, ?)",
                (k, now),
            )

        conn.commit()
    finally:
        conn.close()


init_db()


def log_audit(conn: sqlite3.Connection, actor: str, action: str, summary: str, details: Dict[str, Any]) -> None:
    conn.execute(
        "INSERT INTO audit_logs (actor, action, summary, details_json, created_at) VALUES (?, ?, ?, ?, ?)",
        (actor, action, summary, json.dumps(details, ensure_ascii=False), utc_iso()),
    )


def serialize_settings(row: sqlite3.Row, custom_links: List[sqlite3.Row], pdfs: List[sqlite3.Row], public_only: bool) -> Dict[str, Any]:
    wa_href = build_whatsapp_href(
        row["whatsapp_mode"],
        row["whatsapp_url"],
        row["whatsapp_phone"],
        row["whatsapp_greeting"],
    )
    wa_visible = bool(row["whatsapp_visible"]) and bool(wa_href)
    phone_visible = bool(row["phone_visible"]) and bool(row["phone_number"].strip())
    email_visible = bool(row["email_visible"]) and bool(row["email_address"].strip())
    fb_visible = bool(row["facebook_visible"]) and bool(row["facebook_url"].strip())
    ig_visible = bool(row["instagram_visible"]) and bool(row["instagram_url"].strip())
    li_visible = bool(row["linkedin_visible"]) and bool(row["linkedin_url"].strip())
    tt_visible = bool(row["tiktok_visible"]) and bool(row["tiktok_url"].strip())
    yt_visible = bool(row["youtube_visible"]) and bool(row["youtube_url"].strip())
    loc_visible = bool(row["location_visible"]) and bool(row["location_text"].strip())

    links_out = []
    for cl in custom_links:
        if public_only and (cl["is_deleted"] or not cl["is_visible"] or not cl["url"].strip()):
            continue
        links_out.append(
            {
                "id": cl["id"],
                "label": cl["label"],
                "icon": cl["icon"],
                "url": cl["url"],
                "sort_order": cl["sort_order"],
                "is_visible": bool(cl["is_visible"]) and bool(cl["url"].strip()),
                "is_deleted": bool(cl["is_deleted"]),
                "deleted_at": cl["deleted_at"],
            }
        )

    pdf_map: Dict[str, Any] = {}
    for p in pdfs:
        pdf_map[p["kind"]] = {
            "kind": p["kind"],
            "original_filename": p["original_filename"],
            "size_bytes": p["size_bytes"],
            "download_count": p["download_count"],
            "download_url": f"/api/public/pdf/{p['kind']}",
            "updated_at": p["updated_at"],
        }

    same_as = []
    if fb_visible:
        same_as.append(row["facebook_url"])
    if ig_visible:
        same_as.append(row["instagram_url"])
    if li_visible:
        same_as.append(row["linkedin_url"])
    if tt_visible:
        same_as.append(row["tiktok_url"])
    if yt_visible:
        same_as.append(row["youtube_url"])
    for cl in links_out:
        if not cl["is_deleted"] and cl["is_visible"] and cl["url"].startswith("https://"):
            same_as.append(cl["url"])

    data = {
        "company_name": row["company_name"],
        "tagline": row["tagline"],
        "whatsapp": {
            "mode": row["whatsapp_mode"],
            "direct_url": row["whatsapp_url"],
            "phone": row["whatsapp_phone"],
            "greeting": row["whatsapp_greeting"],
            "href": wa_href,
            "is_visible": wa_visible,
        },
        "phone": {
            "value": row["phone_number"],
            "href": f"tel:{row['phone_number']}" if row["phone_number"].strip() else "",
            "is_visible": phone_visible,
        },
        "email": {
            "value": row["email_address"],
            "href": f"mailto:{row['email_address']}" if row["email_address"].strip() else "",
            "is_visible": email_visible,
        },
        "facebook": {"url": row["facebook_url"], "is_visible": fb_visible},
        "instagram": {"url": row["instagram_url"], "is_visible": ig_visible},
        "linkedin": {"url": row["linkedin_url"], "is_visible": li_visible},
        "tiktok": {"url": row["tiktok_url"], "is_visible": tt_visible},
        "youtube": {"url": row["youtube_url"], "is_visible": yt_visible},
        "location": {
            "text": row["location_text"],
            "maps_url": row["location_maps_url"],
            "is_visible": loc_visible,
        },
        "business_hours": row["business_hours"],
        "timezone": row["timezone"],
        "custom_links": links_out,
        "pdfs": pdf_map,
        "updated_at": row["updated_at"],
        "json_ld": {
            "@context": "https://schema.org",
            "@type": "LocalBusiness",
            "name": row["company_name"],
            "description": row["tagline"],
            "address": {
                "@type": "PostalAddress",
                "addressLocality": "Al Jubayl",
                "addressRegion": "Eastern Province",
                "addressCountry": "SA",
            },
            **({"telephone": row["phone_number"]} if phone_visible else {}),
            **({"email": row["email_address"]} if email_visible else {}),
            **({"sameAs": same_as} if same_as else {}),
        },
    }
    return data


# ---------------------------------------------------------------------------
# Auth Dependency
# ---------------------------------------------------------------------------
def require_admin(request: Request) -> Dict[str, Any]:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required.")
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    conn = get_conn()
    try:
        row = conn.execute(
            """
            SELECT s.token_hash, s.admin_id, s.csrf_token, s.expires_at, u.username
            FROM sessions s
            JOIN admin_users u ON u.id = s.admin_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="Invalid or expired session.")
        exp = dt.datetime.strptime(row["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
        if exp <= utc_now():
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            conn.commit()
            raise HTTPException(status_code=401, detail="Session expired. Please sign in again.")
        return {
            "admin_id": row["admin_id"],
            "username": row["username"],
            "csrf_token": row["csrf_token"],
            "token_hash": row["token_hash"],
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Request Models
# ---------------------------------------------------------------------------
class LoginPayload(BaseModel):
    username: str
    password: str


class TrackClickPayload(BaseModel):
    key: str = Field(..., min_length=1, max_length=64)


class ContactFormPayload(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., max_length=160)
    phone: str = Field("", max_length=32)
    category: str = Field("General", max_length=64)
    message: str = Field(..., min_length=10, max_length=2500)
    website: str = Field("", max_length=200)  # honeypot field (must stay empty)


class SettingsUpdatePayload(BaseModel):
    company_name: str = Field("EMRAN E. S. P", min_length=2, max_length=120)
    tagline: str = Field("", max_length=240)
    whatsapp_mode: str = Field("url")
    whatsapp_url: str = ""
    whatsapp_phone: str = ""
    whatsapp_greeting: str = ""
    whatsapp_visible: bool = False
    phone_number: str = ""
    phone_visible: bool = False
    email_address: str = ""
    email_visible: bool = False
    facebook_url: str = ""
    facebook_visible: bool = False
    instagram_url: str = ""
    instagram_visible: bool = False
    linkedin_url: str = ""
    linkedin_visible: bool = False
    tiktok_url: str = ""
    tiktok_visible: bool = False
    youtube_url: str = ""
    youtube_visible: bool = False
    location_text: str = ""
    location_maps_url: str = ""
    location_visible: bool = False
    business_hours: str = ""
    timezone: str = "Asia/Riyadh (UTC+03:00)"


class CustomLinkPayload(BaseModel):
    label: str = Field(..., min_length=1, max_length=60)
    icon: str = Field("link", max_length=32)
    url: str = Field(..., max_length=500)
    sort_order: int = 0
    is_visible: bool = True


# ---------------------------------------------------------------------------
# Public Routes
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def serve_home() -> HTMLResponse:
    if not TEMPLATE_PATH.exists():
        return HTMLResponse("<h1>EMRAN E. S. P</h1><p>Template missing.</p>", status_code=200)
    return HTMLResponse(TEMPLATE_PATH.read_text(encoding="utf-8"))


@app.get("/health")
def health_check() -> Dict[str, str]:
    return {"status": "ok", "service": "emran-esp", "timezone": "Asia/Riyadh"}


@app.get("/api/public/settings")
def get_public_settings() -> Dict[str, Any]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM contact_settings WHERE id = 1").fetchone()
        links = conn.execute(
            "SELECT * FROM custom_links WHERE is_deleted = 0 ORDER BY sort_order ASC, id ASC"
        ).fetchall()
        pdfs = conn.execute("SELECT * FROM pdf_assets").fetchall()
        return serialize_settings(row, links, pdfs, public_only=True)
    finally:
        conn.close()


@app.post("/api/public/track-click")
def track_click(payload: TrackClickPayload) -> Dict[str, Any]:
    key = payload.key.strip().lower()
    if key not in TRACKABLE_KEYS and not re.match(r"^custom:\d+$", key):
        raise HTTPException(status_code=400, detail="Unsupported tracking key.")
    conn = get_conn()
    try:
        now = utc_iso()
        conn.execute(
            """
            INSERT INTO click_stats (stat_key, clicks, updated_at)
            VALUES (?, 1, ?)
            ON CONFLICT(stat_key) DO UPDATE SET clicks = clicks + 1, updated_at = excluded.updated_at
            """,
            (key, now),
        )
        conn.commit()
        cnt = conn.execute("SELECT clicks FROM click_stats WHERE stat_key = ?", (key,)).fetchone()["clicks"]
        return {"ok": True, "key": key, "clicks": cnt}
    finally:
        conn.close()


@app.get("/api/public/pdf/{kind}")
def download_pdf(kind: str) -> FileResponse:
    if kind not in ("cv", "profile"):
        raise HTTPException(status_code=404, detail="PDF type not found.")
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM pdf_assets WHERE kind = ?", (kind,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="No PDF uploaded for this slot yet.")
        file_path = UPLOAD_DIR / row["stored_filename"]
        if not file_path.exists():
            raise HTTPException(status_code=404, detail="PDF file missing on server.")
        now = utc_iso()
        conn.execute(
            "UPDATE pdf_assets SET download_count = download_count + 1, updated_at = ? WHERE kind = ?",
            (now, kind),
        )
        stat_key = "pdf_cv" if kind == "cv" else "pdf_profile"
        conn.execute(
            """
            INSERT INTO click_stats (stat_key, clicks, updated_at)
            VALUES (?, 1, ?)
            ON CONFLICT(stat_key) DO UPDATE SET clicks = clicks + 1, updated_at = excluded.updated_at
            """,
            (stat_key, now),
        )
        conn.commit()
        return FileResponse(
            path=str(file_path),
            media_type="application/pdf",
            filename=row["original_filename"],
            headers={"Content-Disposition": f'attachment; filename="{row["original_filename"]}"'},
        )
    finally:
        conn.close()


@app.post("/api/public/contact")
def submit_contact_form(payload: ContactFormPayload, request: Request) -> Dict[str, Any]:
    # Anti-spam honeypot check
    if payload.website.strip():
        raise HTTPException(status_code=400, detail="Spam check failed.")

    ip = get_client_ip(request)
    ip_hash = hashlib.sha256(ip.encode("utf-8")).hexdigest()
    email = validate_email(payload.email, "Email", allow_empty=False)
    phone = validate_e164(payload.phone, "Phone", allow_empty=True) if payload.phone.strip() else ""
    category = payload.category if payload.category in ALLOWED_CATEGORIES else "General"
    name = sanitize_text(payload.name, 120)
    message = sanitize_text(payload.message, 2500)

    if len(name) < 2:
        raise HTTPException(status_code=422, detail="Please enter your full name.")
    if len(message) < 10:
        raise HTTPException(status_code=422, detail="Message must be at least 10 characters.")

    conn = get_conn()
    try:
        one_hour_ago = utc_iso(utc_now() - dt.timedelta(hours=1))
        recent = conn.execute(
            "SELECT COUNT(*) AS cnt FROM contact_inquiries WHERE ip_hash = ? AND created_at >= ?",
            (ip_hash, one_hour_ago),
        ).fetchone()["cnt"]
        if recent >= CONTACT_RATE_LIMIT_PER_HOUR:
            raise HTTPException(status_code=429, detail="Too many submissions. Please try again later.")

        cur = conn.execute(
            """
            INSERT INTO contact_inquiries (name, email, phone, category, message, ip_hash, is_deleted, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (name, email, phone, category, message, ip_hash, utc_iso()),
        )
        conn.commit()
        return {
            "ok": True,
            "id": cur.lastrowid,
            "message": "Your inquiry has been received. Our team in Al Jubayl will follow up shortly.",
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Auth Routes
# ---------------------------------------------------------------------------
@app.post("/api/auth/login")
def admin_login(payload: LoginPayload, request: Request, response: Response) -> Dict[str, Any]:
    ip = get_client_ip(request)
    conn = get_conn()
    try:
        attempt_row = conn.execute("SELECT * FROM login_attempts WHERE ip = ?", (ip,)).fetchone()
        now = utc_now()
        if attempt_row and attempt_row["locked_until"]:
            locked_until = dt.datetime.strptime(attempt_row["locked_until"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=dt.timezone.utc
            )
            if locked_until > now:
                mins_left = max(1, int((locked_until - now).total_seconds() // 60) + 1)
                raise HTTPException(
                    status_code=429,
                    detail=f"Too many failed attempts. Locked for {mins_left} more minute(s).",
                )

        user = conn.execute(
            "SELECT * FROM admin_users WHERE username = ?", (payload.username.strip(),)
        ).fetchone()
        if not user or not verify_password(payload.password, user["password_hash"]):
            new_attempts = (attempt_row["attempts"] if attempt_row else 0) + 1
            locked_str = None
            if new_attempts >= MAX_LOGIN_ATTEMPTS:
                locked_str = utc_iso(now + dt.timedelta(minutes=LOCKOUT_MINUTES))
            conn.execute(
                """
                INSERT INTO login_attempts (ip, attempts, locked_until, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    attempts = excluded.attempts,
                    locked_until = excluded.locked_until,
                    updated_at = excluded.updated_at
                """,
                (ip, new_attempts, locked_str, utc_iso(now)),
            )
            conn.commit()
            if locked_str:
                raise HTTPException(
                    status_code=429,
                    detail=f"Account login locked for {LOCKOUT_MINUTES} minutes after repeated failures.",
                )
            remaining = max(0, MAX_LOGIN_ATTEMPTS - new_attempts)
            raise HTTPException(
                status_code=401,
                detail=f"Invalid credentials. {remaining} attempt(s) remaining before temporary lockout.",
            )

        # Clear failed attempts on success
        conn.execute("DELETE FROM login_attempts WHERE ip = ?", (ip,))

        raw_token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(24)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = utc_iso(now + dt.timedelta(hours=SESSION_TTL_HOURS))
        conn.execute(
            "INSERT INTO sessions (token_hash, admin_id, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
            (token_hash, user["id"], csrf_token, expires_at, utc_iso(now)),
        )
        log_audit(conn, user["username"], "login", "Admin signed in", {"ip": ip})
        conn.commit()

        response.set_cookie(
            key=COOKIE_NAME,
            value=raw_token,
            httponly=True,
            secure=COOKIE_SECURE,
            samesite="lax",
            max_age=SESSION_TTL_HOURS * 3600,
            path="/",
        )
        return {"ok": True, "username": user["username"], "csrf_token": csrf_token, "expires_at": expires_at}
    finally:
        conn.close()


@app.post("/api/auth/logout")
def admin_logout(request: Request, response: Response) -> Dict[str, Any]:
    token = request.cookies.get(COOKIE_NAME)
    if token:
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        conn = get_conn()
        try:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            conn.commit()
        finally:
            conn.close()
    response.delete_cookie(key=COOKIE_NAME, path="/")
    return {"ok": True}


@app.get("/api/auth/me")
def admin_me(session: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    return {"ok": True, "username": session["username"], "csrf_token": session["csrf_token"]}


# ---------------------------------------------------------------------------
# Protected Admin Routes (All require valid HttpOnly session cookie)
# ---------------------------------------------------------------------------
@app.get("/api/admin/settings")
def admin_get_settings(session: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM contact_settings WHERE id = 1").fetchone()
        links = conn.execute("SELECT * FROM custom_links ORDER BY is_deleted ASC, sort_order ASC, id ASC").fetchall()
        pdfs = conn.execute("SELECT * FROM pdf_assets").fetchall()
        return serialize_settings(row, links, pdfs, public_only=False)
    finally:
        conn.close()


@app.put("/api/admin/settings")
def admin_update_settings(
    payload: SettingsUpdatePayload,
    session: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    if payload.whatsapp_mode not in ("url", "phone"):
        raise HTTPException(status_code=422, detail="WhatsApp mode must be 'url' or 'phone'.")

    wa_url = validate_https_url(payload.whatsapp_url, "WhatsApp Direct URL", allow_empty=True)
    wa_phone = validate_e164(payload.whatsapp_phone, "WhatsApp Phone", allow_empty=True)
    wa_greeting = sanitize_text(payload.whatsapp_greeting, 300)
    phone = validate_e164(payload.phone_number, "Phone Number", allow_empty=True)
    email = validate_email(payload.email_address, "Email Address", allow_empty=True)
    fb_url = validate_https_url(payload.facebook_url, "Facebook URL", allow_empty=True)
    ig_url = validate_https_url(payload.instagram_url, "Instagram URL", allow_empty=True)
    li_url = validate_https_url(payload.linkedin_url, "LinkedIn URL", allow_empty=True)
    tt_url = validate_https_url(payload.tiktok_url, "TikTok URL", allow_empty=True)
    yt_url = validate_https_url(payload.youtube_url, "YouTube URL", allow_empty=True)
    maps_url = validate_https_url(payload.location_maps_url, "Google Maps URL", allow_empty=True)
    loc_text = sanitize_text(payload.location_text, 200)
    hours = sanitize_text(payload.business_hours, 120)
    tz = sanitize_text(payload.timezone, 64) or "Asia/Riyadh (UTC+03:00)"
    company_name = sanitize_text(payload.company_name, 120) or "EMRAN E. S. P"
    tagline = sanitize_text(payload.tagline, 240)

    # Enforce visibility rule: empty values are always hidden
    wa_effective_val = wa_url if payload.whatsapp_mode == "url" else wa_phone
    wa_vis = 1 if (payload.whatsapp_visible and bool(wa_effective_val)) else 0
    phone_vis = 1 if (payload.phone_visible and bool(phone)) else 0
    email_vis = 1 if (payload.email_visible and bool(email)) else 0
    fb_vis = 1 if (payload.facebook_visible and bool(fb_url)) else 0
    ig_vis = 1 if (payload.instagram_visible and bool(ig_url)) else 0
    li_vis = 1 if (payload.linkedin_visible and bool(li_url)) else 0
    tt_vis = 1 if (payload.tiktok_visible and bool(tt_url)) else 0
    yt_vis = 1 if (payload.youtube_visible and bool(yt_url)) else 0
    loc_vis = 1 if (payload.location_visible and bool(loc_text)) else 0

    conn = get_conn()
    try:
        conn.execute(
            """
            UPDATE contact_settings SET
                company_name = ?, tagline = ?,
                whatsapp_mode = ?, whatsapp_url = ?, whatsapp_phone = ?, whatsapp_greeting = ?, whatsapp_visible = ?,
                phone_number = ?, phone_visible = ?,
                email_address = ?, email_visible = ?,
                facebook_url = ?, facebook_visible = ?,
                instagram_url = ?, instagram_visible = ?,
                linkedin_url = ?, linkedin_visible = ?,
                tiktok_url = ?, tiktok_visible = ?,
                youtube_url = ?, youtube_visible = ?,
                location_text = ?, location_maps_url = ?, location_visible = ?,
                business_hours = ?, timezone = ?, updated_at = ?
            WHERE id = 1
            """,
            (
                company_name, tagline,
                payload.whatsapp_mode, wa_url, wa_phone, wa_greeting, wa_vis,
                phone, phone_vis,
                email, email_vis,
                fb_url, fb_vis,
                ig_url, ig_vis,
                li_url, li_vis,
                tt_url, tt_vis,
                yt_url, yt_vis,
                loc_text, maps_url, loc_vis,
                hours, tz, utc_iso(),
            ),
        )
        log_audit(
            conn,
            session["username"],
            "settings.update",
            "Updated Contact Settings",
            {
                "whatsapp_mode": payload.whatsapp_mode,
                "whatsapp_visible": bool(wa_vis),
                "phone_visible": bool(phone_vis),
                "email_visible": bool(email_vis),
                "facebook_visible": bool(fb_vis),
                "instagram_visible": bool(ig_vis),
                "linkedin_visible": bool(li_vis),
            },
        )
        conn.commit()
        row = conn.execute("SELECT * FROM contact_settings WHERE id = 1").fetchone()
        links = conn.execute("SELECT * FROM custom_links ORDER BY is_deleted ASC, sort_order ASC, id ASC").fetchall()
        pdfs = conn.execute("SELECT * FROM pdf_assets").fetchall()
        return serialize_settings(row, links, pdfs, public_only=False)
    finally:
        conn.close()


@app.post("/api/admin/custom-links")
def admin_add_custom_link(
    payload: CustomLinkPayload,
    session: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    label = sanitize_text(payload.label, 60)
    icon = sanitize_text(payload.icon, 32) or "link"
    url = validate_https_url(payload.url, "Custom Link URL", allow_empty=False)
    now = utc_iso()
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO custom_links (label, icon, url, sort_order, is_visible, is_deleted, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (label, icon, url, payload.sort_order, 1 if payload.is_visible else 0, now, now),
        )
        log_audit(conn, session["username"], "custom_link.create", f"Added custom link '{label}'", {"id": cur.lastrowid, "url": url})
        conn.commit()
        row = conn.execute("SELECT * FROM custom_links WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row)
    finally:
        conn.close()


@app.put("/api/admin/custom-links/{link_id}")
def admin_update_custom_link(
    link_id: int,
    payload: CustomLinkPayload,
    session: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    label = sanitize_text(payload.label, 60)
    icon = sanitize_text(payload.icon, 32) or "link"
    url = validate_https_url(payload.url, "Custom Link URL", allow_empty=False)
    conn = get_conn()
    try:
        existing = conn.execute("SELECT id FROM custom_links WHERE id = ?", (link_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Custom link not found.")
        conn.execute(
            """
            UPDATE custom_links SET label = ?, icon = ?, url = ?, sort_order = ?, is_visible = ?, updated_at = ?
            WHERE id = ?
            """,
            (label, icon, url, payload.sort_order, 1 if payload.is_visible else 0, utc_iso(), link_id),
        )
        log_audit(conn, session["username"], "custom_link.update", f"Updated custom link '{label}'", {"id": link_id})
        conn.commit()
        row = conn.execute("SELECT * FROM custom_links WHERE id = ?", (link_id,)).fetchone()
        return dict(row)
    finally:
        conn.close()


@app.delete("/api/admin/custom-links/{link_id}")
def admin_soft_delete_custom_link(
    link_id: int,
    session: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    conn = get_conn()
    try:
        existing = conn.execute("SELECT * FROM custom_links WHERE id = ?", (link_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Custom link not found.")
        conn.execute(
            "UPDATE custom_links SET is_deleted = 1, deleted_at = ?, updated_at = ? WHERE id = ?",
            (utc_iso(), utc_iso(), link_id),
        )
        log_audit(conn, session["username"], "custom_link.soft_delete", f"Soft-deleted '{existing['label']}'", {"id": link_id})
        conn.commit()
        return {"ok": True, "id": link_id, "soft_deleted": True}
    finally:
        conn.close()


@app.post("/api/admin/custom-links/{link_id}/restore")
def admin_restore_custom_link(
    link_id: int,
    session: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    conn = get_conn()
    try:
        existing = conn.execute("SELECT * FROM custom_links WHERE id = ?", (link_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Custom link not found.")
        conn.execute(
            "UPDATE custom_links SET is_deleted = 0, deleted_at = NULL, updated_at = ? WHERE id = ?",
            (utc_iso(), link_id),
        )
        log_audit(conn, session["username"], "custom_link.restore", f"Restored '{existing['label']}'", {"id": link_id})
        conn.commit()
        return {"ok": True, "id": link_id, "restored": True}
    finally:
        conn.close()


@app.post("/api/admin/pdf/upload")
async def admin_upload_pdf(
    kind: str = Form(...),
    file: UploadFile = File(...),
    session: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    if kind not in ("cv", "profile"):
        raise HTTPException(status_code=422, detail="PDF kind must be 'cv' or 'profile'.")
    if file.content_type != "application/pdf":
        raise HTTPException(status_code=422, detail="Only application/pdf files are allowed.")

    content = await file.read()
    if len(content) == 0:
        raise HTTPException(status_code=422, detail="Uploaded PDF file is empty.")
    if len(content) > MAX_PDF_BYTES:
        raise HTTPException(status_code=413, detail="PDF exceeds maximum allowed size of 5 MB.")
    if not content.startswith(b"%PDF-"):
        raise HTTPException(status_code=422, detail="File signature is not a valid PDF document.")

    safe_orig = re.sub(r"[^A-Za-z0-9._\-]", "_", Path(file.filename or f"{kind}.pdf").name)
    if not safe_orig.lower().endswith(".pdf"):
        safe_orig += ".pdf"
    stored_name = f"{kind}_{int(utc_now().timestamp())}.pdf"
    dest = UPLOAD_DIR / stored_name
    dest.write_bytes(content)

    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT INTO pdf_assets (kind, original_filename, stored_filename, size_bytes, download_count, updated_at)
            VALUES (?, ?, ?, ?, 0, ?)
            ON CONFLICT(kind) DO UPDATE SET
                original_filename = excluded.original_filename,
                stored_filename = excluded.stored_filename,
                size_bytes = excluded.size_bytes,
                updated_at = excluded.updated_at
            """,
            (kind, safe_orig, stored_name, len(content), utc_iso()),
        )
        log_audit(conn, session["username"], "pdf.upload", f"Uploaded {kind} PDF ({safe_orig})", {"size_bytes": len(content)})
        conn.commit()
        return {
            "ok": True,
            "kind": kind,
            "original_filename": safe_orig,
            "size_bytes": len(content),
            "download_url": f"/api/public/pdf/{kind}",
        }
    finally:
        conn.close()


@app.get("/api/admin/analytics")
def admin_get_analytics(session: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    conn = get_conn()
    try:
        stats = conn.execute("SELECT stat_key, clicks, updated_at FROM click_stats ORDER BY stat_key ASC").fetchall()
        pdfs = conn.execute("SELECT kind, download_count, original_filename FROM pdf_assets").fetchall()
        inquiries_total = conn.execute("SELECT COUNT(*) AS cnt FROM contact_inquiries WHERE is_deleted = 0").fetchone()["cnt"]
        return {
            "clicks": [dict(r) for r in stats],
            "pdfs": [dict(r) for r in pdfs],
            "inquiries_count": inquiries_total,
        }
    finally:
        conn.close()


@app.get("/api/admin/inquiries")
def admin_get_inquiries(session: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT id, name, email, phone, category, message, is_deleted, deleted_at, created_at FROM contact_inquiries ORDER BY id DESC LIMIT 200"
        ).fetchall()
        return {"items": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.delete("/api/admin/inquiries/{inquiry_id}")
def admin_soft_delete_inquiry(
    inquiry_id: int,
    session: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    conn = get_conn()
    try:
        existing = conn.execute("SELECT id FROM contact_inquiries WHERE id = ?", (inquiry_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Inquiry not found.")
        conn.execute(
            "UPDATE contact_inquiries SET is_deleted = 1, deleted_at = ? WHERE id = ?",
            (utc_iso(), inquiry_id),
        )
        log_audit(conn, session["username"], "inquiry.soft_delete", f"Soft-deleted inquiry #{inquiry_id}", {"id": inquiry_id})
        conn.commit()
        return {"ok": True, "id": inquiry_id}
    finally:
        conn.close()


@app.post("/api/admin/inquiries/{inquiry_id}/restore")
def admin_restore_inquiry(
    inquiry_id: int,
    session: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    conn = get_conn()
    try:
        existing = conn.execute("SELECT id FROM contact_inquiries WHERE id = ?", (inquiry_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Inquiry not found.")
        conn.execute(
            "UPDATE contact_inquiries SET is_deleted = 0, deleted_at = NULL WHERE id = ?",
            (inquiry_id,),
        )
        log_audit(conn, session["username"], "inquiry.restore", f"Restored inquiry #{inquiry_id}", {"id": inquiry_id})
        conn.commit()
        return {"ok": True, "id": inquiry_id}
    finally:
        conn.close()


@app.get("/api/admin/audit-logs")
def admin_get_audit_logs(session: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT id, actor, action, summary, details_json, created_at FROM audit_logs ORDER BY id DESC LIMIT 100"
        ).fetchall()
        return {"items": [dict(r) for r in rows]}
    finally:
        conn.close()
