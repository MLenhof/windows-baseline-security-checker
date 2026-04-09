import json
from pathlib import Path
from reportlab.lib.pagesizes import LETTER
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak
)
from reportlab.lib.units import inch


def _build_styles():
    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        fontSize=22,
        leading=26,
        textColor=colors.HexColor("#143b63"),
        alignment=TA_CENTER,
        spaceAfter=10,
    ))

    styles.add(ParagraphStyle(
        name="ReportSubtitle",
        parent=styles["Normal"],
        fontSize=10,
        leading=13,
        textColor=colors.HexColor("#4a5568"),
        alignment=TA_CENTER,
        spaceAfter=16,
    ))

    styles.add(ParagraphStyle(
        name="SectionHeader",
        parent=styles["Heading2"],
        fontSize=14,
        leading=18,
        textColor=colors.HexColor("#143b63"),
        spaceBefore=10,
        spaceAfter=8,
    ))

    styles.add(ParagraphStyle(
        name="BodySmall",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        textColor=colors.black,
    ))

    styles.add(ParagraphStyle(
        name="Body",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        textColor=colors.black,
    ))

    styles.add(ParagraphStyle(
        name="FindingTitle",
        parent=styles["Heading3"],
        fontSize=11,
        leading=14,
        textColor=colors.HexColor("#102a43"),
        spaceAfter=6,
    ))

    return styles


def _status_color(status: str):
    status = (status or "").upper()
    if status == "PASS":
        return colors.HexColor("#2f855a")
    if status == "WARNING":
        return colors.HexColor("#b7791f")
    if status == "FAIL":
        return colors.HexColor("#c53030")
    if status == "ERROR":
        return colors.HexColor("#7b341e")
    return colors.black


def _risk_color(risk: str):
    risk = (risk or "").upper()
    if risk == "LOW":
        return colors.HexColor("#2f855a")
    if risk == "MEDIUM":
        return colors.HexColor("#b7791f")
    if risk == "HIGH":
        return colors.HexColor("#c53030")
    return colors.black


def _safe(text):
    if text is None:
        return ""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def generate_executive_summary(report: dict) -> str:
    summary = report.get("summary", {})
    top_fixes = report.get("top_fixes", [])
    overall_risk = report.get("report_info", {}).get("overall_risk", "UNKNOWN")

    fail_count = summary.get("fail", 0)
    warning_count = summary.get("warning", 0)
    error_count = summary.get("error", 0)

    if overall_risk == "HIGH":
        intro = "This system has several high-risk issues that should be addressed as soon as possible."
    elif overall_risk == "MEDIUM":
        intro = "This system has some security gaps that should be reviewed and addressed."
    else:
        intro = "This system is generally well configured, with no major security concerns identified."

    if top_fixes:
        key_items = [item.get("name") for item in top_fixes[:3]]
        key_items = [item for item in key_items if item]

        if key_items:
            focus = "The most important areas to focus on are: " + ", ".join(key_items) + "."
        else:
            focus = ""
    else:
        focus = ""

    if fail_count > 0:
        closing = "Addressing these items will significantly improve the overall security posture of the system."
    elif warning_count > 0 or error_count > 0:
        closing = "Reviewing these items will help strengthen the system's overall security posture."
    else:
        closing = "No immediate action is required at this time."

    return f"{intro} {focus} {closing}".strip()


def generate_what_this_means(report: dict) -> str:
    summary = report.get("summary", {})
    overall_risk = report.get("report_info", {}).get("overall_risk", "UNKNOWN")

    fail_count = summary.get("fail", 0)
    warning_count = summary.get("warning", 0)
    error_count = summary.get("error", 0)

    if overall_risk == "HIGH":
        return (
            "Overall, this system needs attention in several important security areas, "
            "but the issues identified are common and can typically be improved through "
            "standard configuration changes."
        )

    if overall_risk == "MEDIUM":
        return (
            "Overall, this system appears reasonably secure, but there are a few areas "
            "that should be reviewed to improve consistency and reduce risk."
        )

    if fail_count == 0 and warning_count == 0 and error_count == 0:
        return (
            "Overall, this system appears well configured based on the checks performed, "
            "with no immediate baseline gaps identified."
        )

    return (
        "Overall, the system appears stable, but the findings should still be reviewed "
        "to confirm the environment matches the intended security baseline."
    )

def generate_risk_snapshot(report: dict) -> list:
    summary = report.get("summary", {})
    findings = report.get("findings", [])

    fail_count = summary.get("fail", 0)
    warning_count = summary.get("warning", 0)
    error_count = summary.get("error", 0)

    snapshot = []

    # High-risk summary
    snapshot.append(f"{fail_count} high-risk issue(s) identified")

    # Warning summary
    if warning_count == 0:
        snapshot.append("No warning-level issues detected")
    else:
        snapshot.append(f"{warning_count} warning-level issue(s) detected")

    # Determine primary risk category (based on FAIL findings)
    category_counts = {}

    for finding in findings:
        if finding.get("status") == "FAIL":
            category = finding.get("category", "Other")
            category_counts[category] = category_counts.get(category, 0) + 1

    if category_counts:
        primary_category = max(category_counts, key=category_counts.get)
        snapshot.append(f"Primary risk area: {primary_category}")

    # Error note (optional but useful)
    if error_count > 0:
        snapshot.append(f"{error_count} check(s) could not be fully assessed")

    return snapshot


def add_footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#718096"))

    footer_text = "Generated by Windows Baseline Checker"
    page_number_text = f"Page {doc.page}"

    canvas.drawString(doc.leftMargin, 0.4 * inch, footer_text)
    canvas.drawRightString(LETTER[0] - doc.rightMargin, 0.4 * inch, page_number_text)

    canvas.restoreState()


def build_pdf_report(report: dict, output_path: str):
    styles = _build_styles()
    doc = SimpleDocTemplate(
        output_path,
        pagesize=LETTER,
        leftMargin=0.7 * inch,
        rightMargin=0.7 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
    )

    story = []

    report_info = report.get("report_info", {})
    summary = report.get("summary", {})
    top_fixes = report.get("top_fixes", [])
    findings = report.get("findings", [])

    generated_at = report_info.get("generated_at", "Unknown")
    
    hostname = report_info.get("hostname", "Unknown")

    # Optional override for demo/public reports
    display_hostname = report_info.get("display_hostname", hostname)

    overall_risk = report_info.get("overall_risk", "Unknown")

    # Page 1: Executive Overview
    story.append(Paragraph("Windows Baseline Security Report", styles["ReportTitle"]))
    story.append(
        Paragraph(
            f"System: <b>{_safe(display_hostname)}</b> &nbsp;&nbsp;&nbsp; Generated: <b>{_safe(generated_at)}</b>",
            styles["ReportSubtitle"],
        )
    )

    story.append(Paragraph("Executive Summary", styles["SectionHeader"]))

    exec_summary_text = generate_executive_summary(report)
    story.append(Paragraph(exec_summary_text, styles["Body"]))
    story.append(Spacer(1, 0.08 * inch))

    what_this_means_text = generate_what_this_means(report)
    story.append(
        Paragraph(
            f"<b>What this means:</b><br/>{_safe(what_this_means_text)}",
            styles["Body"]
        )
    )
    story.append(Spacer(1, 0.2 * inch))

    risk_table = Table(
        [[
            Paragraph("<b>Overall Risk</b>", styles["Body"]),
            Paragraph(
                f'<font color="{_risk_color(overall_risk)}"><b>{_safe(overall_risk)}</b></font>',
                styles["Body"]
            ),
            Paragraph("<b>Total Checks</b>", styles["Body"]),
            Paragraph(f"<b>{summary.get('total_checks', 0)}</b>", styles["Body"]),
        ]],
        colWidths=[1.5 * inch, 1.3 * inch, 1.5 * inch, 1.0 * inch]
    )
    risk_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#edf2f7")),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#cbd5e0")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e0")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(risk_table)
    story.append(Spacer(1, 0.18 * inch))

    story.append(Paragraph("Summary", styles["SectionHeader"]))
    summary_table = Table(
        [[
            "PASS", str(summary.get("pass", 0)),
            "WARNING", str(summary.get("warning", 0)),
            "FAIL", str(summary.get("fail", 0)),
            "ERROR", str(summary.get("error", 0)),
        ]],
        colWidths=[0.9 * inch, 0.6 * inch, 1.0 * inch, 0.6 * inch, 0.7 * inch, 0.6 * inch, 0.8 * inch, 0.6 * inch]
    )
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.white),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#cbd5e0")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (1, 0), (1, 0), "CENTER"),
        ("ALIGN", (3, 0), (3, 0), "CENTER"),
        ("ALIGN", (5, 0), (5, 0), "CENTER"),
        ("ALIGN", (7, 0), (7, 0), "CENTER"),
        ("TEXTCOLOR", (0, 0), (0, 0), colors.HexColor("#2f855a")),
        ("TEXTCOLOR", (2, 0), (2, 0), colors.HexColor("#b7791f")),
        ("TEXTCOLOR", (4, 0), (4, 0), colors.HexColor("#c53030")),
        ("TEXTCOLOR", (6, 0), (6, 0), colors.HexColor("#7b341e")),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 0.2 * inch))

    story.append(Paragraph("Risk Snapshot", styles["SectionHeader"]))

    snapshot_items = generate_risk_snapshot(report)

    for item in snapshot_items:
        story.append(Paragraph(f"• {_safe(item)}", styles["Body"]))

    story.append(Spacer(1, 0.2 * inch))


    # Page 2: Recommended Actions
    story.append(PageBreak())
    story.append(Paragraph("Top 5 Recommended Actions", styles["SectionHeader"]))

    if top_fixes:
        top_fix_rows = [[
            Paragraph('<font color="white"><b>Priority Item</b></font>', styles["BodySmall"]),
            Paragraph('<font color="white"><b>Status</b></font>', styles["BodySmall"]),
            Paragraph('<font color="white"><b>Recommendation</b></font>', styles["BodySmall"]),
            Paragraph('<font color="white"><b>Why This Matters</b></font>', styles["BodySmall"]),
        ]]
        for item in top_fixes:
            status = _safe(item.get("status", ""))
            severity = _safe(item.get("severity", ""))
            title = f"{_safe(item.get('check_id', ''))} - {_safe(item.get('name', ''))}<br/><font size='8'>Severity: {severity}</font>"
            top_fix_rows.append([
                Paragraph(title, styles["BodySmall"]),
                Paragraph(
                    f'<font color="{_status_color(status)}"><b>{status}</b></font>',
                    styles["BodySmall"]
                ),
                Paragraph(_safe(item.get("recommendation", "")), styles["BodySmall"]),
                Paragraph(_safe(item.get("business_impact", "")), styles["BodySmall"]),
            ])

        top_fix_table = Table(
            top_fix_rows,
            colWidths=[1.8 * inch, 0.75 * inch, 2.2 * inch, 2.15 * inch],
            repeatRows=1
        )
        top_fix_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#143b63")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#cbd5e0")),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e2e8f0")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 10),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ]))
        story.append(top_fix_table)
    else:
        story.append(Paragraph("No recommended actions identified.", styles["Body"]))

    # Page 3+: Detailed Findings
    story.append(PageBreak())
    story.append(Paragraph("Detailed Findings", styles["SectionHeader"]))

    for idx, finding in enumerate(findings, start=1):
        title = (
            f"{idx}. {_safe(finding.get('check_id', ''))} - "
            f"{_safe(finding.get('name', ''))} "
            f'(<font color="{_status_color(finding.get("status", ""))}"><b>{_safe(finding.get("status", ""))}</b></font>)'
        )
        story.append(Paragraph(title, styles["FindingTitle"]))

        detail_rows = [
            [Paragraph("<b>Category</b>", styles["BodySmall"]), Paragraph(_safe(finding.get("category", "")), styles["BodySmall"])],
            [Paragraph("<b>Severity</b>", styles["BodySmall"]), Paragraph(_safe(finding.get("severity", "")), styles["BodySmall"])],
            [Paragraph("<b>Explanation</b>", styles["BodySmall"]), Paragraph(_safe(finding.get("explanation", "")), styles["BodySmall"])],
            [Paragraph("<b>Why This Matters</b>", styles["BodySmall"]), Paragraph(_safe(finding.get("business_impact", "")), styles["BodySmall"])],
            [Paragraph("<b>Recommendation</b>", styles["BodySmall"]), Paragraph(_safe(finding.get("recommendation", "")), styles["BodySmall"])],
        ]

        detail_table = Table(detail_rows, colWidths=[1.35 * inch, 5.95 * inch])
        detail_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f7fafc")),
            ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#cbd5e0")),
            ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#e2e8f0")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(detail_table)
        story.append(Spacer(1, 0.14 * inch))

    doc.build(
        story,
        onFirstPage=add_footer,
        onLaterPages=add_footer
    )


if __name__ == "__main__":
    report_path = Path("security_report.json")
    output_path = Path("customer_security_report.pdf")

    with report_path.open("r", encoding="utf-8") as f:
        report = json.load(f)

    build_pdf_report(report, str(output_path))
    print(f"PDF created: {output_path}")