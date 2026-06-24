"""PDF incident report generator using reportlab (pure Python, no system deps)."""
import io
from datetime import datetime, timezone

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak,
)
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT

# ── Colour palette ────────────────────────────────────────────────────────────
NAVY       = colors.HexColor("#0a0f1e")
AMBER      = colors.HexColor("#f5a623")
RED        = colors.HexColor("#ef4444")
GREEN      = colors.HexColor("#22c55e")
ORANGE     = colors.HexColor("#f97316")
BLUE       = colors.HexColor("#60a5fa")
SLATE      = colors.HexColor("#5a6f9a")
LIGHT_BG   = colors.HexColor("#f8fafc")
BORDER     = colors.HexColor("#e0e4f0")
IMPACT_BG  = colors.HexColor("#fef2f2")
NIS2_BG    = colors.HexColor("#eff6ff")
NIS2_BLUE  = colors.HexColor("#1e40af")

W, H = A4
MARGIN = 20 * mm

VERDICT_COLOURS = {
    "CONFIRMED_THREAT": (RED, colors.HexColor("#fef2f2")),
    "LIKELY_THREAT": (ORANGE, colors.HexColor("#fff7ed")),
    "LIKELY_FALSE_POSITIVE": (GREEN, colors.HexColor("#f0fdf4")),
    "INSUFFICIENT_DATA": (SLATE, LIGHT_BG),
}

VERDICT_LABELS = {
    "CONFIRMED_THREAT": "CONFIRMED THREAT",
    "LIKELY_THREAT": "LIKELY THREAT",
    "LIKELY_FALSE_POSITIVE": "LIKELY FALSE POSITIVE",
    "INSUFFICIENT_DATA": "INSUFFICIENT DATA",
}

NODE_COLOURS = {
    "classifier": BLUE, "investigator": AMBER, "pivoteer": ORANGE,
    "impact_assessor": GREEN, "verdicteer": SLATE,
}

# Hex strings for inline reportlab XML (hexval() returns 'xrrggbb', not 'rrggbb')
def _hex(c: colors.Color) -> str:
    return "#%06x" % (int(c.red * 255) << 16 | int(c.green * 255) << 8 | int(c.blue * 255))


def _styles():
    base = getSampleStyleSheet()
    def S(name, **kw):
        return ParagraphStyle(name, parent=base["Normal"], **kw)
    return {
        "title": S("title", fontSize=18, textColor=NAVY, fontName="Helvetica-Bold",
                   spaceAfter=2),
        "subtitle": S("subtitle", fontSize=9, textColor=SLATE),
        "h2": S("h2", fontSize=8, textColor=SLATE, fontName="Helvetica-Bold",
                letterSpacing=1, spaceAfter=6, spaceBefore=16,
                textTransform="uppercase"),
        "body": S("body", fontSize=10, textColor=NAVY, spaceAfter=4, leading=15),
        "small": S("small", fontSize=8.5, textColor=SLATE, leading=13),
        "mono": S("mono", fontSize=8.5, textColor=NAVY, fontName="Courier", leading=13),
        "verdict_title": S("vt", fontSize=13, fontName="Helvetica-Bold"),
        "verdict_conf": S("vc", fontSize=9, textColor=SLATE, fontName="Courier"),
        "verdict_body": S("vb", fontSize=10, textColor=NAVY, leading=15),
        "action": S("action", fontSize=10, textColor=NAVY, leading=14, leftIndent=12),
        "nis2_title": S("nt", fontSize=10, fontName="Helvetica-Bold", textColor=NIS2_BLUE),
        "nis2_body": S("nb", fontSize=9, textColor=NIS2_BLUE, leading=14),
    }


def generate_pdf(state: dict, alert_id: str, triage_seconds: int = 0) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=MARGIN, rightMargin=MARGIN,
        topMargin=MARGIN, bottomMargin=MARGIN,
        title=f"FreightGuard AI — {alert_id}",
    )

    S = _styles()
    story = []

    verdict = state.get("verdict", "INSUFFICIENT_DATA")
    v_colour, v_bg = VERDICT_COLOURS.get(verdict, (SLATE, LIGHT_BG))
    v_label = VERDICT_LABELS.get(verdict, verdict)
    confidence_pct = int((state.get("confidence") or 0) * 100)

    # ── Header ─────────────────────────────────────────────────────────────────
    header_data = [[
        Paragraph("<b>🚚 FreightGuard AI</b> — Incident Report", S["title"]),
        Paragraph(f"<b>{alert_id}</b><br/>"
                  f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M UTC')}<br/>"
                  f"{state.get('attack_name', '')}",
                  ParagraphStyle("hdr_right", parent=S["small"], alignment=TA_RIGHT)),
    ]]
    t = Table(header_data, colWidths=[W - 2*MARGIN - 60*mm, 60*mm])
    t.setStyle(TableStyle([
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("LINEBELOW", (0,0), (-1,-1), 2, AMBER),
        ("BOTTOMPADDING", (0,0), (-1,-1), 8),
    ]))
    story.append(t)
    story.append(Spacer(1, 8))

    # ── Verdict banner ─────────────────────────────────────────────────────────
    story.append(Paragraph("Verdict", S["h2"]))
    banner_data = [[
        Paragraph(f"<b><font color='#{_hex(v_colour)[1:]}'>{v_label}</font></b>",
                  S["verdict_title"]),
        Paragraph(f"Confidence: {confidence_pct}% · Triage: {triage_seconds}s",
                  S["verdict_conf"]),
    ], [
        Paragraph(state.get("plain_english_summary", ""), S["verdict_body"]),
        "",
    ]]
    bt = Table(banner_data, colWidths=[W - 2*MARGIN - 40*mm, 40*mm])
    bt.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), v_bg),
        ("BOX", (0,0), (-1,-1), 1.5, v_colour),
        ("ROUNDEDCORNERS", [5]),
        ("PADDING", (0,0), (-1,-1), 10),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("SPAN", (0,1), (1,1)),
    ]))
    story.append(bt)
    story.append(Spacer(1, 4))

    # ── Incident details ───────────────────────────────────────────────────────
    story.append(Paragraph("Incident Details", S["h2"]))
    raw = state.get("raw_alert", {})
    rows = [
        ["Alert ID", alert_id],
        ["Alert type", state.get("alert_type", "")],
        ["Attack class", f"{state.get('attack_class','')} — {state.get('attack_name','')}"],
        ["Priority", (state.get("initial_priority") or "").upper()],
        ["Verdict", v_label],
        ["Confidence", f"{confidence_pct}%"],
    ]
    if raw.get("account") or raw.get("username"):
        rows.append(["Account", raw.get("account") or raw.get("username")])
    if raw.get("source_ip"):
        ip_v = (state.get("ip_reputation") or {}).get("verdict", "")
        rows.append(["Source IP", f"{raw['source_ip']} ({ip_v.upper() if ip_v else 'unknown'})"])
    if raw.get("sender_domain"):
        rows.append(["Sender domain", raw["sender_domain"]])

    detail_data = [[
        Paragraph(f"<b>{k}</b>", ParagraphStyle("dk", parent=S["small"], textColor=SLATE, fontName="Helvetica-Bold")),
        Paragraph(v, S["body"]),
    ] for k, v in rows]

    dt = Table(detail_data, colWidths=[35*mm, W - 2*MARGIN - 35*mm])
    dt.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (0,-1), LIGHT_BG),
        ("LINEBELOW", (0,0), (-1,-2), 0.5, BORDER),
        ("BOX", (0,0), (-1,-1), 0.5, BORDER),
        ("PADDING", (0,0), (-1,-1), 6),
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
    ]))
    story.append(dt)

    # ── Business impact ────────────────────────────────────────────────────────
    total_value = state.get("total_cargo_value", 0)
    shipments = state.get("shipments_at_risk", [])
    if total_value > 0:
        story.append(Paragraph("Business Impact", S["h2"]))
        story.append(Paragraph(
            f"<b><font color='#ef4444'>£{total_value:,.0f} in {len(shipments)} shipment{'s' if len(shipments)!=1 else ''} at risk</font></b>",
            S["body"]))
        story.append(Paragraph(state.get("business_impact_summary", ""), S["body"]))

        if shipments:
            sh_data = [["PRO Number", "Carrier", "Consignee", "Commodity", "Value", "Status"]]
            for s in shipments:
                sh_data.append([
                    Paragraph(s.get("pro_number",""), S["mono"]),
                    s.get("carrier",""),
                    s.get("consignee","")[:30],
                    (s.get("commodity_type","")).title(),
                    f"£{s.get('cargo_value',0):,.0f}",
                    (s.get("status","")).replace("_"," ").title(),
                ])
            col_w = [32*mm, 30*mm, 38*mm, 25*mm, 20*mm, 22*mm]
            st = Table(sh_data, colWidths=col_w)
            st.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (-1,0), LIGHT_BG),
                ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
                ("FONTSIZE", (0,0), (-1,0), 8),
                ("TEXTCOLOR", (0,0), (-1,0), SLATE),
                ("LINEBELOW", (0,0), (-1,0), 1, BORDER),
                ("LINEBELOW", (0,1), (-1,-1), 0.5, BORDER),
                ("BOX", (0,0), (-1,-1), 0.5, BORDER),
                ("PADDING", (0,0), (-1,-1), 5),
                ("FONTSIZE", (0,1), (-1,-1), 9),
                ("TEXTCOLOR", (4,1), (4,-1), RED),
                ("FONTNAME", (4,1), (4,-1), "Helvetica-Bold"),
            ]))
            story.append(Spacer(1, 4))
            story.append(st)

    # ── Investigation timeline ─────────────────────────────────────────────────
    story.append(Paragraph("Investigation Timeline", S["h2"]))
    for step in state.get("investigation_steps", []):
        try:
            ts = datetime.fromisoformat(step["timestamp"]).strftime("%H:%M:%S")
        except Exception:
            ts = "—"
        node = step.get("node", "")
        node_col = NODE_COLOURS.get(node, SLATE)
        row = [[
            Paragraph(ts, S["small"]),
            Paragraph(f"<b><font color='#{_hex(node_col)[1:]}'>{node.upper()}</font></b>", S["small"]),
            Paragraph(step.get("finding",""), S["body"]),
        ]]
        if step.get("detail"):
            row.append(["", "", Paragraph(step["detail"], S["mono"])])
        tl = Table(row, colWidths=[14*mm, 24*mm, W - 2*MARGIN - 38*mm])
        tl.setStyle(TableStyle([
            ("LINEBELOW", (0,0), (-1,-1), 0.5, BORDER),
            ("PADDING", (0,0), (-1,-1), 4),
            ("VALIGN", (0,0), (-1,-1), "TOP"),
        ]))
        story.append(tl)

    # ── Recommended actions ────────────────────────────────────────────────────
    story.append(Paragraph("Recommended Actions", S["h2"]))
    for action in state.get("recommended_actions", []):
        story.append(Paragraph(f"→  {action}", S["action"]))
        story.append(Spacer(1, 3))

    # ── Analyst reasoning ──────────────────────────────────────────────────────
    story.append(Paragraph("Analyst Reasoning", S["h2"]))
    story.append(Paragraph(state.get("verdict_reasoning",""), S["body"]))

    # ── Page 2: NIS2 + insurance ───────────────────────────────────────────────
    story.append(PageBreak())

    story.append(Paragraph("NIS2 Notification Requirements", S["h2"]))
    nis2_content = ""
    if verdict in ("CONFIRMED_THREAT", "LIKELY_THREAT"):
        nis2_content = (
            "<b>This incident may require regulatory notification.</b> NIS2 (Article 23) "
            "requires operators of essential services in the transport sector to notify their "
            "national competent authority of significant incidents.<br/><br/>"
            "• <b>Early warning:</b> Within 24 hours of becoming aware of a significant incident<br/>"
            "• <b>Incident notification:</b> Within 72 hours — initial assessment of severity and impact<br/>"
            "• <b>Final report:</b> Within one month — full incident description, root cause, measures taken<br/><br/>"
            f"This incident {'meets' if verdict == 'CONFIRMED_THREAT' else 'may meet'} the threshold "
            "for a significant incident if it has caused or is capable of causing significant disruption "
            "to your transport operations or financial loss exceeding your NIS2 reporting threshold.<br/><br/>"
            "<b>UK equivalent:</b> UK NIS Regulations 2018 apply equivalent obligations. Notify the "
            "relevant Competent Authority (CAA, DfT, or OFCOM depending on sub-sector)."
        )
    else:
        nis2_content = (
            f"Based on the current verdict ({v_label}), this incident does not appear to meet the "
            "NIS2 threshold for mandatory notification. Retain this report for your incident log."
        )

    nis2_table = Table(
        [[Paragraph("<b>EU NIS2 / UK NIS Regulations — Transport Operators</b>", S["nis2_title"]),],
         [Paragraph(nis2_content, S["nis2_body"])]],
        colWidths=[W - 2*MARGIN],
    )
    nis2_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), NIS2_BG),
        ("BOX", (0,0), (-1,-1), 1, colors.HexColor("#bfdbfe")),
        ("PADDING", (0,0), (-1,-1), 10),
    ]))
    story.append(nis2_table)

    story.append(Spacer(1, 12))
    story.append(Paragraph("Insurance Documentation", S["h2"]))
    ins_text = (
        "This report was automatically generated by FreightGuard AI and constitutes a contemporaneous "
        "record of the security investigation. It documents the alert received, evidence gathered, "
        "tools consulted, business impact assessed, and actions recommended.<br/><br/>"
        "For cyber insurance claims, this report provides: incident timeline, evidence chain, "
        "financial exposure estimate, and recommended remediation steps.<br/><br/>"
        f"<b>Report integrity:</b> Generated {datetime.now().strftime('%Y-%m-%d %H:%M UTC')} · "
        f"Investigation ID {alert_id} · FreightGuard AI v0.1 · CONFIDENTIAL"
    )
    story.append(Paragraph(ins_text, S["body"]))

    doc.build(story)
    return buf.getvalue()
