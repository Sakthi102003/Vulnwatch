from __future__ import annotations

from io import BytesIO
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.schemas import VulnerabilityFinding


def _severity_summary(vulnerabilities: list[dict[str, Any]]) -> list[list[str]]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in vulnerabilities:
        severity = str(finding.get("severity", "low"))
        if severity in counts:
            counts[severity] += 1
    return [["Critical", str(counts["critical"])], ["High", str(counts["high"])], ["Medium", str(counts["medium"])], ["Low", str(counts["low"])] ]


def build_scan_pdf(scan: dict[str, Any]) -> BytesIO:
    buffer = BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SectionHeading", parent=styles["Heading2"], textColor=colors.HexColor("#0ea5e9"), spaceAfter=10))
    styles.add(ParagraphStyle(name="BodySmall", parent=styles["BodyText"], fontSize=9, leading=12, alignment=TA_LEFT))

    vulnerabilities = scan.get("vulnerabilities", [])
    story = [
        Paragraph("VulnWatch Security Report", styles["Title"]),
        Spacer(1, 0.18 * inch),
        Paragraph(f"Target URL: {scan.get('target_url', 'N/A')}", styles["BodyText"]),
        Paragraph(f"Scan Date: {scan.get('created_at', 'N/A')}", styles["BodyText"]),
        Paragraph(f"Risk Score: {scan.get('risk_score', 0)} / 100", styles["BodyText"]),
        Paragraph(f"Risk Level: {scan.get('risk_label', 'Secure')}", styles["BodyText"]),
        Spacer(1, 0.15 * inch),
        Paragraph("Vulnerability Summary", styles["SectionHeading"]),
    ]

    summary_table = Table([["Severity", "Count"]] + _severity_summary(vulnerabilities), colWidths=[2.2 * inch, 1.0 * inch])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#334155")),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 8),
            ]
        )
    )
    story.append(summary_table)
    story.append(Spacer(1, 0.2 * inch))

    story.append(Paragraph("Detailed Findings", styles["SectionHeading"]))
    if not vulnerabilities:
        story.append(Paragraph("No vulnerabilities were recorded during this scan.", styles["BodyText"]))
    else:
        for finding in vulnerabilities:
            story.append(Paragraph(f"<b>{finding.get('name', 'Finding')}</b>", styles["BodyText"]))
            story.append(Paragraph(f"Severity: {finding.get('severity', 'low')}", styles["BodySmall"]))
            story.append(Paragraph(f"Affected URL: {finding.get('affected_url', 'N/A')}", styles["BodySmall"]))
            story.append(Paragraph(f"Description: {finding.get('description', '')}", styles["BodySmall"]))
            story.append(Paragraph(f"Recommended Fix: {finding.get('recommended_fix', '')}", styles["BodySmall"]))
            evidence = finding.get("evidence")
            if evidence:
                story.append(Paragraph(f"Evidence: {evidence}", styles["BodySmall"]))
            story.append(Spacer(1, 0.12 * inch))

    document.build(story)
    buffer.seek(0)
    return buffer
