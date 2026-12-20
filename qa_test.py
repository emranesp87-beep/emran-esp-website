"""Automated end-to-end QA suite for EMRAN E. S. P FastAPI + SQLite backend."""
import os
import sys
import tempfile
from pathlib import Path

# Use an isolated temporary database for QA so we never pollute the seed DB
tmp_dir = Path(tempfile.mkdtemp(prefix="emran_qa_"))
os.environ["DATABASE_PATH"] = str(tmp_dir / "qa.db")
os.environ["UPLOAD_DIR"] = str(tmp_dir / "uploads")
os.environ["COOKIE_SECURE"] = "false"
os.environ["ADMIN_USERNAME"] = "admin"
os.environ["ADMIN_PASSWORD"] = "EmranESP@2026!"

sys.path.insert(0, str(Path(__file__).parent))
import generate_seed_pdf
(tmp_dir / "uploads").mkdir(parents=True, exist_ok=True)
generate_seed_pdf.build_pdf(tmp_dir / "uploads" / "company_profile.pdf")

import app as backend
from fastapi.testclient import TestClient

client = TestClient(backend.app)
passed = []
failed = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        passed.append(name)
        print(f"  [PASS] {name}")
    else:
        failed.append((name, detail))
        print(f"  [FAIL] {name}: {detail}")


print("=== EMRAN E. S. P — QA VERIFICATION SUITE ===")

# 1. Health & Public Home
r = client.get("/health")
check("Health endpoint responds 200", r.status_code == 200 and r.json().get("status") == "ok")

r = client.get("/")
check("Homepage serves HTML", r.status_code == 200 and "EMRAN E. S. P" in r.text)

# 2. Exact Seed Data Verification
r = client.get("/api/public/settings")
data = r.json()
check("Seed WhatsApp exact URL", data["whatsapp"]["href"] == "https://wa.me/message/MRKMGN3ECGBVC1" and data["whatsapp"]["is_visible"] is True)
check("Seed Phone exact E.164", data["phone"]["value"] == "+966571949220" and data["phone"]["is_visible"] is True)
check("Seed Email exact", data["email"]["value"] == "emranesp10@gmail.com" and data["email"]["is_visible"] is True)
check("Seed Facebook exact URL", data["facebook"]["url"] == "https://www.facebook.com/share/1A1KTc5bPc/" and data["facebook"]["is_visible"] is True)
check("Seed Instagram hidden", data["instagram"]["is_visible"] is False and data["instagram"]["url"] == "")
check("Seed LinkedIn hidden", data["linkedin"]["is_visible"] is False and data["linkedin"]["url"] == "")
check("Dynamic JSON-LD populated", data["json_ld"]["telephone"] == "+966571949220" and data["json_ld"]["email"] == "emranesp10@gmail.com")

# 3. Security: Unauthenticated access to ALL Admin endpoints returns 401
admin_checks = [
    ("GET", "/api/admin/settings"),
    ("PUT", "/api/admin/settings"),
    ("POST", "/api/admin/custom-links"),
    ("DELETE", "/api/admin/custom-links/1"),
    ("GET", "/api/admin/analytics"),
    ("GET", "/api/admin/inquiries"),
    ("GET", "/api/admin/audit-logs"),
    ("POST", "/api/admin/pdf/upload"),
    ("GET", "/api/auth/me"),
]
for method, path in admin_checks:
    res = client.request(method, path)
    check(f"Unauth blocked {method} {path} -> 401", res.status_code == 401, f"got {res.status_code}")

# 4. Login rate-limiting & lockout (5 failures -> 429)
for i in range(4):
    res = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    check(f"Failed login attempt #{i+1} returns 401", res.status_code == 401, f"got {res.status_code}")
res5 = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
check("5th failed login triggers 429 lockout", res5.status_code == 429, f"got {res5.status_code}")

# Reset lockout in QA DB directly to proceed with valid admin tests
conn = backend.get_conn()
conn.execute("DELETE FROM login_attempts")
conn.commit()
conn.close()

# 5. Valid Admin Login & Cookie Flags
res = client.post("/api/auth/login", json={"username": "admin", "password": "EmranESP@2026!"})
set_cookie = res.headers.get("set-cookie", "").lower()
check("Valid login succeeds", res.status_code == 200 and res.json().get("ok") is True)
check("Session cookie HttpOnly & SameSite", "httponly" in set_cookie and "samesite=lax" in set_cookie, set_cookie)

# 6. Admin Settings Validation (block javascript:, http://, bad email, bad E.164)
bad_payload = {
    "company_name": "EMRAN E. S. P",
    "whatsapp_mode": "url",
    "whatsapp_url": "javascript:alert(1)",
    "whatsapp_visible": True,
}
check("Blocks javascript: URL scheme", client.put("/api/admin/settings", json=bad_payload).status_code == 422)

bad_http = {
    "company_name": "EMRAN E. S. P",
    "whatsapp_mode": "url",
    "whatsapp_url": "http://insecure.example.com",
    "whatsapp_visible": True,
}
check("Blocks http:// non-HTTPS URL", client.put("/api/admin/settings", json=bad_http).status_code == 422)

bad_email = {"company_name": "EMRAN E. S. P", "email_address": "not-an-email", "email_visible": True}
check("Blocks invalid email format", client.put("/api/admin/settings", json=bad_email).status_code == 422)

bad_phone = {"company_name": "EMRAN E. S. P", "phone_number": "0571949220", "phone_visible": True}
check("Blocks non-E.164 phone number", client.put("/api/admin/settings", json=bad_phone).status_code == 422)

# 7. Admin CRUD: Switch WhatsApp Mode B + verify greeting link + toggle visibility rule
update_b = {
    "company_name": "EMRAN E. S. P",
    "tagline": "Reliable Workforce & Service Coordination — Al Jubayl, Saudi Arabia",
    "whatsapp_mode": "phone",
    "whatsapp_url": "https://wa.me/message/MRKMGN3ECGBVC1",
    "whatsapp_phone": "+966571949220",
    "whatsapp_greeting": "Hello EMRAN",
    "whatsapp_visible": True,
    "phone_number": "+966571949220",
    "phone_visible": True,
    "email_address": "emranesp10@gmail.com",
    "email_visible": True,
    "facebook_url": "https://www.facebook.com/share/1A1KTc5bPc/",
    "facebook_visible": True,
    "instagram_url": "",
    "instagram_visible": True,  # should be forced False because URL is empty!
    "linkedin_url": "",
    "linkedin_visible": False,
    "location_text": "Al Jubayl, Eastern Province, Saudi Arabia",
    "location_visible": True,
    "timezone": "Asia/Riyadh (UTC+03:00)",
}
res = client.put("/api/admin/settings", json=update_b)
u = res.json()
check("WhatsApp Mode B builds greeting URL", res.status_code == 200 and u["whatsapp"]["href"] == "https://wa.me/966571949220?text=Hello%20EMRAN")
check("Empty field forces is_visible=False", u["instagram"]["is_visible"] is False)

# Restore Mode A
update_a = dict(update_b, whatsapp_mode="url", whatsapp_visible=True)
res = client.put("/api/admin/settings", json=update_a)
check("WhatsApp Mode A never prepends wa.me", res.json()["whatsapp"]["href"] == "https://wa.me/message/MRKMGN3ECGBVC1")

# 8. Custom Link Add / Soft Delete / Restore
cl = client.post("/api/admin/custom-links", json={"label": "Portfolio", "icon": "globe", "url": "https://example.com", "sort_order": 1, "is_visible": True})
check("Create custom link", cl.status_code == 200 and cl.json()["label"] == "Portfolio")
cl_id = cl.json()["id"]

del_res = client.delete(f"/api/admin/custom-links/{cl_id}")
check("Soft delete custom link", del_res.status_code == 200 and del_res.json()["soft_deleted"] is True)
pub_after_del = client.get("/api/public/settings").json()
check("Soft-deleted link hidden from public", len(pub_after_del["custom_links"]) == 0)

rest_res = client.post(f"/api/admin/custom-links/{cl_id}/restore")
check("Restore (Undo) custom link", rest_res.status_code == 200 and rest_res.json()["restored"] is True)
pub_after_rest = client.get("/api/public/settings").json()
check("Restored link visible on public", len(pub_after_rest["custom_links"]) == 1)

# 9. PDF Upload Validation & Download Counter
bad_pdf = client.post("/api/admin/pdf/upload", data={"kind": "cv"}, files={"file": ("fake.txt", b"not a pdf", "text/plain")})
check("Reject non-PDF upload MIME", bad_pdf.status_code == 422)

fake_sig = client.post("/api/admin/pdf/upload", data={"kind": "cv"}, files={"file": ("fake.pdf", b"not really pdf", "application/pdf")})
check("Reject spoofed PDF signature", fake_sig.status_code == 422)

valid_pdf_bytes = (tmp_dir / "uploads" / "company_profile.pdf").read_bytes()
good_pdf = client.post("/api/admin/pdf/upload", data={"kind": "cv"}, files={"file": ("emran_cv.pdf", valid_pdf_bytes, "application/pdf")})
check("Accept valid PDF upload", good_pdf.status_code == 200 and good_pdf.json()["original_filename"] == "emran_cv.pdf")

dl = client.get("/api/public/pdf/cv")
check("PDF download has attachment header", dl.status_code == 200 and "attachment" in dl.headers.get("content-disposition", "").lower())

# 10. Public Contact Form (Honeypot + Valid + Soft Delete/Restore)
spam = client.post("/api/public/contact", json={"name": "Bot", "email": "bot@spam.com", "category": "General", "message": "Buy cheap links now!!", "website": "http://spam.site"})
check("Honeypot blocks spam submission", spam.status_code == 400)

valid_msg = client.post("/api/public/contact", json={"name": "Tariq Ahmed", "email": "tariq@example.com", "phone": "+966501234567", "category": "Manpower Supply", "message": "Need 12 technicians in Al Jubayl next month."})
check("Valid contact inquiry saved", valid_msg.status_code == 200 and valid_msg.json()["ok"] is True)
inq_id = valid_msg.json()["id"]

# 11. Click tracking + Analytics + Audit Logs
client.post("/api/public/track-click", json={"key": "whatsapp"})
analytics = client.get("/api/admin/analytics").json()
wa_stat = next((x for x in analytics["clicks"] if x["stat_key"] == "whatsapp"), None)
pdf_cv_stat = next((x for x in analytics["clicks"] if x["stat_key"] == "pdf_cv"), None)
check("WhatsApp click tracked", wa_stat is not None and wa_stat["clicks"] == 1)
check("PDF download counter incremented", pdf_cv_stat is not None and pdf_cv_stat["clicks"] == 1)

audits = client.get("/api/admin/audit-logs").json()["items"]
check("Audit logs record admin mutations", len(audits) >= 5)

# 12. Logout invalidates session
client.post("/api/auth/logout")
check("After logout admin route returns 401", client.get("/api/admin/settings").status_code == 401)

print(f"\nSUMMARY: {len(passed)} passed, {len(failed)} failed")
if failed:
    for n, d in failed:
        print(f"  FAILURE: {n} -> {d}")
    sys.exit(1)
