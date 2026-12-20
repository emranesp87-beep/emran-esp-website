"""Generate the initial A4 Company Profile PDF for EMRAN E. S. P using only verified details."""
from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.pdfgen import canvas

OUT_PATH = Path(__file__).parent / "uploads" / "company_profile.pdf"
OUT_PATH.parent.mkdir(parents=True, exist_ok=True)


def build_pdf(out_path: Path) -> None:
    c = canvas.Canvas(str(out_path), pagesize=A4)
    w, h = A4

    # Header band
    c.setFillColor(colors.HexColor("#0B1220"))
    c.rect(0, h - 135, w, 135, stroke=0, fill=1)

    c.setFillColor(colors.HexColor("#10B981"))
    c.rect(0, h - 139, w, 4, stroke=0, fill=1)

    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 24)
    c.drawString(48, h - 68, "EMRAN E. S. P")

    c.setFillColor(colors.HexColor("#94A3B8"))
    c.setFont("Helvetica", 11)
    c.drawString(48, h - 92, "Al Jubayl, Eastern Province, Saudi Arabia")
    c.drawString(48, h - 110, "Official Profile & Verified Contact Directory")

    # Section: Verified Contact Details
    y = h - 185
    c.setFillColor(colors.HexColor("#0F172A"))
    c.setFont("Helvetica-Bold", 14)
    c.drawString(48, y, "Verified Contact Details")
    c.setStrokeColor(colors.HexColor("#10B981"))
    c.setLineWidth(1.5)
    c.line(48, y - 6, 220, y - 6)

    y -= 34
    contacts = [
        ("Phone (Direct / Call)", "+966571949220"),
        ("Email", "emranesp10@gmail.com"),
        ("WhatsApp", "https://wa.me/message/MRKMGN3ECGBVC1"),
        ("Facebook", "https://www.facebook.com/share/1A1KTc5bPc/"),
        ("Location", "Al Jubayl, Eastern Province, Saudi Arabia"),
        ("Timezone / Hours", "Asia/Riyadh (UTC+03:00)"),
    ]
    for label, value in contacts:
        c.setFillColor(colors.HexColor("#475569"))
        c.setFont("Helvetica-Bold", 10)
        c.drawString(48, y, label)
        c.setFillColor(colors.HexColor("#0F172A"))
        c.setFont("Helvetica", 10)
        c.drawString(195, y, value)
        c.setStrokeColor(colors.HexColor("#E2E8F0"))
        c.setLineWidth(0.6)
        c.line(48, y - 8, w - 48, y - 8)
        y -= 28

    # Section: Inquiry Categories
    y -= 24
    c.setFillColor(colors.HexColor("#0F172A"))
    c.setFont("Helvetica-Bold", 14)
    c.drawString(48, y, "Available Inquiry Categories")
    c.setStrokeColor(colors.HexColor("#10B981"))
    c.setLineWidth(1.5)
    c.line(48, y - 6, 235, y - 6)

    y -= 30
    categories = [
        "Manpower Supply",
        "Service Request",
        "Project / Collaboration",
        "General Inquiries",
    ]
    for cat in categories:
        c.setFillColor(colors.HexColor("#10B981"))
        c.circle(54, y + 3, 3, stroke=0, fill=1)
        c.setFillColor(colors.HexColor("#1E293B"))
        c.setFont("Helvetica", 11)
        c.drawString(68, y, cat)
        y -= 24

    # Placeholder note for admin replacement
    y -= 26
    c.setFillColor(colors.HexColor("#F8FAFC"))
    c.setStrokeColor(colors.HexColor("#CBD5E1"))
    c.roundRect(48, y - 58, w - 96, 68, 6, stroke=1, fill=1)
    c.setFillColor(colors.HexColor("#0F172A"))
    c.setFont("Helvetica-Bold", 10)
    c.drawString(62, y - 14, "Admin PDF Management Notice")
    c.setFillColor(colors.HexColor("#475569"))
    c.setFont("Helvetica", 9.5)
    c.drawString(
        62,
        y - 32,
        "This default A4 profile was generated from verified seed contact data.",
    )
    c.drawString(
        62,
        y - 46,
        "Replace it anytime from Admin Dashboard > PDF Management (PDF only, max 5 MB).",
    )

    # Footer
    c.setFillColor(colors.HexColor("#64748B"))
    c.setFont("Helvetica", 8.5)
    c.drawString(48, 36, "EMRAN E. S. P  |  Al Jubayl, Eastern Province, Saudi Arabia  |  +966571949220")
    c.drawRightString(w - 48, 36, "emranesp10@gmail.com")

    c.showPage()
    c.save()


if __name__ == "__main__":
    build_pdf(OUT_PATH)
    print(f"Generated {OUT_PATH} ({OUT_PATH.stat().st_size} bytes)")
