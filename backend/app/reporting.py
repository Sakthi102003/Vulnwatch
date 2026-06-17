from __future__ import annotations

import io
from collections import Counter
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .schemas import VulnerabilityFinding


RISK_WEIGHTS = {"critical": 10, "high": 7, "medium": 4, "low": 1}


def calculate_risk_score(findings: list[VulnerabilityFinding]) -> tuple[int, int, str]:
    raw_points = sum(RISK_WEIGHTS[finding.severity] for finding in findings)
    score = min(100, raw_points * 5)

    if score >= 80:
        label = "Critical Risk"
    elif score >= 50:
        label = "High Risk"
    elif score >= 20:
        label = "Moderate Risk"
    else:
        label = "Secure"

    return score, raw_points, label


def build_vulnerability_summary(findings: list[VulnerabilityFinding]) -> dict[str, Any]:
    severity_counts = Counter(finding.severity for finding in findings)
    score, raw_points, label = calculate_risk_score(findings)
    return {
        "score": score,
        "raw_points": raw_points,
        "label": label,
        "severity_counts": dict(severity_counts),
    }


def generate_pdf_report(scan: dict[str, Any]) -> bytes:
    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36,
        title="VulnWatch Report",
    )

    styles = getSampleStyleSheet()
    story: list[Any] = []

    title = styles["Title"]
    title.textColor = colors.HexColor("#0ea5e9")
    story.append(Paragraph("VulnWatch Security Report", title))
    story.append(Spacer(1, 0.2 * inch))

    body = styles["BodyText"]
    story.append(Paragraph(f"<b>Target URL:</b> {scan['target_url']}", body))
    story.append(Paragraph(f"<b>Scan Date:</b> {scan['created_at']}", body))
    story.append(Paragraph(f"<b>Risk Score:</b> {scan.get('risk_score', 0)} ({scan.get('risk_label', 'N/A')})", body))
    story.append(Spacer(1, 0.2 * inch))

    findings: list[dict[str, Any]] = scan.get("vulnerabilities", [])
    summary = build_vulnerability_summary([VulnerabilityFinding(**finding) for finding in findings])

    summary_data = [
        ["Metric", "Value"],
        ["Total Findings", str(len(findings))],
        ["Critical", str(summary["severity_counts"].get("critical", 0))],
        ["High", str(summary["severity_counts"].get("high", 0))],
        ["Medium", str(summary["severity_counts"].get("medium", 0))],
        ["Low", str(summary["severity_counts"].get("low", 0))],
    ]
    table = Table(summary_data, colWidths=[2.3 * inch, 3.4 * inch])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#334155")),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("PADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(Paragraph("<b>Vulnerability Summary</b>", body))
    story.append(Spacer(1, 0.1 * inch))
    story.append(table)
    story.append(Spacer(1, 0.25 * inch))

    story.append(Paragraph("<b>Detailed Findings</b>", body))
    story.append(Spacer(1, 0.1 * inch))
    for finding in findings:
        story.append(Paragraph(f"<b>{finding['name']}</b> - {finding['severity'].title()}", body))
        story.append(Paragraph(f"Affected URL: {finding['affected_url']}", body))
        story.append(Paragraph(f"Description: {finding['description']}", body))
        story.append(Paragraph(f"Recommended Fix: {finding['recommended_fix']}", body))
        if finding.get("evidence"):
            story.append(Paragraph(f"Evidence: {finding['evidence']}", body))
        story.append(Spacer(1, 0.12 * inch))

    story.append(Paragraph("<b>Recommended Mitigations</b>", body))
    story.append(Paragraph(
        "Patch missing headers, enforce TLS 1.2+, review exposed services, validate all input server-side, and retest after remediation.",
        body,
    ))

    document.build(story)
    buffer.seek(0)
    return buffer.read()
