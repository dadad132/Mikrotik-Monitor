"""The payslip as a till-style receipt: what a settled invoice actually paid for.

A narrow 80 mm slip, like the one a shop till prints, so it reads as proof of
purchase rather than a second copy of the invoice. It is drawn from the very
same values as the invoice (web_auth._invoice_data) and goes beside it in the
payment email. It carries no pay link and no bank details, because either
would read as "this is still owed" and invite somebody to pay twice. No VAT
has been charged, and the slip says so.

Layout started from a Granite 4 Tiny draft (one canvas, centre/row/separator
helpers) and was fixed by hand: one canvas, one page, height worked out from
the content so nothing is cut off and no blank page is ever produced.
"""
from __future__ import annotations

import io
import time

from .invoice_pdf import INK, MUTED, _font_names, _mark


def render(d: dict, *, payment_id: str = "",
           paid_until: float | None = None, sample: bool = False) -> bytes:
    """A single-page, 80 mm wide till receipt for one settled invoice."""
    from reportlab.lib.colors import HexColor
    from reportlab.lib.units import mm
    from reportlab.lib.utils import simpleSplit
    from reportlab.pdfgen import canvas

    reg, bold = _font_names()
    ink, muted, green = HexColor(INK), HexColor(MUTED), HexColor("#15803d")
    WIDTH = 80 * mm
    MARGIN = 4 * mm
    INNER = WIDTH - 2 * MARGIN

    def s(v):
        return str(v if v is not None else "")

    def money(v):
        return f"{d['sym']}{v:,.2f}"

    pid = s(payment_id)
    if pid.startswith("eft:"):
        method = "Bank Transfer (EFT)"
    elif pid:
        method = "Card (Yoco)"
    else:
        method = "Recorded Payment"

    when = ""
    if paid_until:
        try:
            when = time.strftime("%d %B %Y",
                                 time.localtime(float(paid_until))).lstrip("0")
        except (TypeError, ValueError, OSError, OverflowError):
            when = ""
    slip_no = s(d["invoice_no"]).replace("EMT-", "PS-", 1)

    # Build the slip as a list of drawing ops first, so the page height can be
    # worked out from the content before the single canvas is created.
    ops = []  # (kind, payload, line height)

    def centre(text, font=reg, size=8, color=ink):
        for part in simpleSplit(s(text), font, size, INNER) or [""]:
            ops.append(("centre", (part, font, size, color), size * 1.35))

    def text(value, font=reg, size=7.5, color=ink):
        for part in simpleSplit(s(value), font, size, INNER) or [""]:
            ops.append(("left", (part, font, size, color), size * 1.35))

    def fit(value, font=reg, size=6.5, color=muted, smallest=3.6):
        """One line, shrunk to fit the slip, so a quoted note stays intact."""
        value = s(value)
        while size > smallest and _width(value, font, size) > INNER:
            size -= 0.1
        if _width(value, font, size) > INNER:
            return text(value, font, smallest, color)
        ops.append(("left", (value, font, size, color), max(size, 5) * 1.35))

    def row(label, value, font=reg, size=7.5, color=ink):
        value = s(value)
        lw = _width(label + "  ", bold, size)
        parts = simpleSplit(value, font, size, INNER - lw) or [""]
        ops.append(("row", (label, parts[0], font, size, color), size * 1.4))
        for extra in parts[1:]:
            ops.append(("right", (extra, font, size, color), size * 1.4))

    def separator(dashed=True):
        ops.append(("rule", dashed, 3.2 * mm))

    def gap(h=1.5 * mm):
        ops.append(("gap", None, h))

    def _width(t, font, size):
        from reportlab.pdfbase.pdfmetrics import stringWidth
        return stringWidth(t, font, size)

    ops.append(("mark", None, 12 * mm))
    centre(d["seller_name"], bold, 10)
    if d.get("seller_tagline"):
        centre(d["seller_tagline"], reg, 6.5, muted)
    for k, v in d.get("seller_bits") or []:
        centre(f"{k}: {v}", reg, 6.5, muted)
    separator(False)
    centre("SAMPLE \u00b7 PAYSLIP" if sample else "PAYSLIP", bold, 12)
    centre("Payment Confirmation", reg, 7, muted)
    gap()
    row("Payslip #", slip_no)
    row("Invoice #", d["invoice_no"])
    row("Payment Date", d["paid_on"])
    row("Customer", d["company"])
    row("Account Ref", d["reference"])
    separator()
    text(d["item"], bold, 8)
    if d.get("item_detail"):
        text(d["item_detail"], reg, 6.5, muted)
    gap()
    row("Amount Paid", money(d["total"]), bold, 10)
    row("Currency", d["currency"])
    row("Balance Due", money(0))
    row("Status", "PAID IN FULL", bold, 8, green)
    separator()
    row("Payment Method", method)
    if pid:
        row("Payment ID", pid)
    if when:
        row("Paid Up Until", when)
    if d.get("fx_note"):
        gap()
        fit(d["fx_note"], reg, 6.5, muted)
    separator()
    centre("No VAT has been charged.", reg, 7)
    centre("This slip confirms payment in full.", reg, 7)
    if d.get("support_email"):
        centre(f"Questions: {d['support_email']}", reg, 6.5, muted)
    gap()
    centre("*** PAID ***", bold, 9, green)
    centre("Thank you", reg, 7, muted)

    height = 2 * MARGIN + sum(h for _, _, h in ops)
    out = io.BytesIO()
    # Left uncompressed: a till slip is tiny, and plain streams keep its text
    # searchable and the file comfortably above an empty-page size.
    c = canvas.Canvas(out, pagesize=(WIDTH, height), pageCompression=0)
    c.setTitle(f"Payslip {d['invoice_no']}")
    c.setAuthor(s(d["seller_name"]))
    c.setSubject(f"Payment confirmation for {d['company']}")

    y = height - MARGIN
    for kind, p, h in ops:
        y -= h
        if kind == "mark":
            _mark(c, (WIDTH - 10 * mm) / 2, y + 1 * mm, 10 * mm)
        elif kind == "centre":
            t, font, size, color = p
            c.setFont(font, size)
            c.setFillColor(color)
            c.drawCentredString(WIDTH / 2, y, t)
        elif kind == "left":
            t, font, size, color = p
            c.setFont(font, size)
            c.setFillColor(color)
            c.drawString(MARGIN, y, t)
        elif kind == "right":
            t, font, size, color = p
            c.setFont(font, size)
            c.setFillColor(color)
            c.drawRightString(WIDTH - MARGIN, y, t)
        elif kind == "row":
            label, t, font, size, color = p
            c.setFont(bold, size)
            c.setFillColor(ink)
            c.drawString(MARGIN, y, label)
            c.setFont(font, size)
            c.setFillColor(color)
            c.drawRightString(WIDTH - MARGIN, y, t)
        elif kind == "rule":
            c.saveState()
            c.setStrokeColor(muted)
            c.setLineWidth(0.5)
            if p:
                c.setDash(2, 1.5)
            c.line(MARGIN, y + h / 2, WIDTH - MARGIN, y + h / 2)
            c.restoreState()
    c.showPage()
    c.save()
    return out.getvalue()


def filename(d: dict) -> str:
    """What the payslip attachment is called."""
    return f"EasyMikroTik-payslip-{d['invoice_no']}.pdf"
