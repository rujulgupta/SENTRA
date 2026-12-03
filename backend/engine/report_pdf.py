import io
from datetime import datetime
from typing import Any, Dict, List
from xml.sax.saxutils import escape
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether, HRFlowable
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

def generate_assessment_pdf(assessment: Dict[str, Any], findings: List[Dict[str, Any]]) -> bytes:
    """Generate a clean, professional PDF assessment report using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    # Custom styles
    brand_style = ParagraphStyle(
        "Brand",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=26,
        textColor=colors.HexColor("#292b26"),
        spaceAfter=6
    )
    subtitle_style = ParagraphStyle(
        "SubTitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#77766f"),
        spaceAfter=14
    )
    h2_style = ParagraphStyle(
        "Heading2Custom",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=18,
        textColor=colors.HexColor("#655544"),
        spaceBefore=14,
        spaceAfter=6
    )
    body_style = ParagraphStyle(
        "BodyCustom",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#292b26")
    )
    bold_body = ParagraphStyle(
        "BoldBody",
        parent=body_style,
        fontName="Helvetica-Bold"
    )
    code_style = ParagraphStyle(
        "CodeCustom",
        parent=body_style,
        fontName="Courier",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#34352f")
    )

    story = []

    # 1. Header & Branding
    story.append(Paragraph("SENTRA — Security Assessment Report", brand_style))
    story.append(Spacer(1, 2))
    story.append(Paragraph("Evidence-Based Vulnerability Intelligence &amp; Prioritization", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#655544"), spaceAfter=15))

    # 2. Executive Meta Table
    score = assessment.get("security_score", 100)
    score_color = colors.HexColor("#56725b") if score >= 80 else colors.HexColor("#c87940") if score >= 60 else colors.HexColor("#c74d3d")

    meta_data = [
        [
            Paragraph("<b>Assessment ID:</b>", body_style),
            Paragraph(str(assessment.get("id", "")), body_style),
            Paragraph("<b>Security Score:</b>", body_style),
            Paragraph(f"<font color='{score_color.hexval()}'><b>{score}/100</b></font>", bold_body)
        ],
        [
            Paragraph("<b>Target:</b>", body_style),
            Paragraph(str(assessment.get("target", "")), code_style),
            Paragraph("<b>Scan Profile:</b>", body_style),
            Paragraph(str(assessment.get("scan_profile", "Comprehensive")).title(), body_style)
        ],
        [
            Paragraph("<b>Assessment Date:</b>", body_style),
            Paragraph(str(assessment.get("created_at", "")[:10]), body_style),
            Paragraph("<b>Execution Status:</b>", body_style),
            Paragraph(str(assessment.get("status", "")).title(), bold_body)
        ],
        [
            Paragraph("<b>Total Findings:</b>", body_style),
            Paragraph(str(assessment.get("findings_count", len(findings))), bold_body),
            Paragraph("<b>Critical / High:</b>", body_style),
            Paragraph(f"{assessment.get('critical_count', 0)} Critical, {assessment.get('high_count', 0)} High", body_style)
        ]
    ]

    meta_table = Table(meta_data, colWidths=[110, 180, 100, 140])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f6f3ec")),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#e3ded5")),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#e3ded5")),
        ('TOPPADDING', (0,0), (-1,-1), 6),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "<b>Security Score Methodology:</b> Score starts at 100 and deducts deterministic points per finding by SENTRA Priority "
        "(Critical: -20, High: -10, Medium: -5, Low: -2, Informational: 0; minimum 0). It reflects observed exposure within the selected scan profile only.",
        body_style
    ))
    story.append(Spacer(1, 15))

    # 3. Executive Summary
    story.append(Paragraph("1. Executive Summary", h2_style))
    if not findings:
        story.append(Paragraph(
            "An authorized assessment was performed on the specified target. No open vulnerabilities or exposed services matching the scan profile checks were observed. Note that this reflects the scope of checks completed and does not guarantee the total absence of security risks.",
            body_style
        ))
    else:
        crit = assessment.get("critical_count", 0)
        high = assessment.get("high_count", 0)
        story.append(Paragraph(
            f"This assessment identified <b>{len(findings)} total findings</b> on <code>{assessment.get('target')}</code>. "
            f"Of these, <b>{crit} are classified as Critical</b> and <b>{high} as High priority</b>. "
            "Remediation should focus first on findings confirmed by reachable evidence and exposed network services.",
            body_style
        ))
    story.append(Spacer(1, 10))

    # 4. Summary Table of Findings
    if findings:
        story.append(Paragraph("2. Prioritized Findings Table", h2_style))
        table_data = [[
            Paragraph("<b>ID</b>", bold_body),
            Paragraph("<b>Finding Title</b>", bold_body),
            Paragraph("<b>Scanner</b>", bold_body),
            Paragraph("<b>Severity</b>", bold_body),
            Paragraph("<b>Priority</b>", bold_body)
        ]]

        sev_colors = {
            "Critical": colors.HexColor("#c74d3d"),
            "High": colors.HexColor("#c87940"),
            "Medium": colors.HexColor("#b99a4d"),
            "Low": colors.HexColor("#718873"),
            "Informational": colors.HexColor("#8b9088"),
        }

        for f in findings:
            prio = f.get("sentra_priority", "Low")
            orig = f.get("original_severity", "Low")
            table_data.append([
                Paragraph(f.get("id", ""), code_style),
                Paragraph(f.get("title", ""), body_style),
                Paragraph(f.get("source_scanner", ""), body_style),
                Paragraph(orig, body_style),
                Paragraph(f"<b>{prio}</b>", body_style)
            ])

        findings_table = Table(table_data, colWidths=[80, 220, 75, 75, 80])
        findings_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#efe9df")),
            ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#e3ded5")),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#e3ded5")),
            ('TOPPADDING', (0,0), (-1,-1), 5),
            ('BOTTOMPADDING', (0,0), (-1,-1), 5),
        ]))
        story.append(findings_table)
        story.append(Spacer(1, 15))

    # 5. Detailed Findings & Remediation Guidance
    if findings:
        story.append(Paragraph("3. Detailed Evidence & Remediation", h2_style))
        for idx, f in enumerate(findings, start=1):
            ai = f.get("ai_analysis") or {}
            explanation = ai.get("explanation") or f.get("explanation") or ""
            impact = ai.get("impact") or f.get("impact") or ""
            ai_remediation = ai.get("remediation") or f.get("ai_remediation") or ""
            remediation_text = ai_remediation or f.get("remediation") or "Inspect and update service configuration."
            evidence_html = escape(str(f.get("evidence", "No evidence recorded."))).replace("\n", "<br/>")

            status_labels = {
                "DETERMINISTIC": "Deterministic Rule Analysis",
                "LOCAL_ACCEPTED": "Local AI (Validated)",
                "CLOUD_CORRECTED": "Cloud-Corrected Local AI",
                "CLOUD_GENERATED": "Cloud AI",
                "CACHE_HIT": "Cached Validated Analysis",
                "PENDING_CLOUD_REVIEW": "Pending Cloud Review (Partial Local Analysis)",
                "HUMAN_REVIEW_REQUIRED": "Human Review Required",
                "UNAVAILABLE": "AI Analysis Unavailable",
            }
            proc_status = ai.get("processing_status") or ("UNAVAILABLE" if not ai else "CLOUD_GENERATED")
            source_label = status_labels.get(proc_status, proc_status)
            pending_secs = ai.get("pending_cloud_sections") or []
            missing_info = ai.get("missing_information") or ""
            classification = str(f.get("classification", "Potential Vulnerability"))
            confirmation_note = (
                "Confirmed by supporting scanner proof"
                if classification == "Verified Vulnerability"
                else "Not confirmed as an exploitable vulnerability (scanner observation only)"
            )
            guidance_ready = bool(ai.get("evidence_sufficient_for_remediation", ai.get("evidence_sufficient", bool(explanation))))
            guidance_note = (
                "Precautionary defensive steps supported by observation"
                if guidance_ready
                else "Additional configuration details needed"
            )
            human_req = bool(ai.get("human_review_needed", True))
            review_state = str(f.get("review_status", "Open") or "Open")
            verification_note = (
                f"Required ({review_state})" if human_req else f"Completed / Optional ({review_state})"
            )

            detail_blocks = [
                Paragraph(f"<b>{idx}. {escape(str(f.get('title', '')))}</b> [{escape(str(f.get('id', '')))}]", bold_body),
                Paragraph(f"<b>Asset:</b> {escape(str(f.get('host', '')))}:{escape(str(f.get('port', '')))} | <b>Priority:</b> {escape(str(f.get('sentra_priority', '')))} | <b>Scanner Severity:</b> {escape(str(f.get('original_severity', '')))} | <b>Classification:</b> {escape(classification)}", body_style),
                Paragraph(f"<b>Confirmation Status:</b> {escape(confirmation_note)} | <b>Defensive Guidance:</b> {escape(guidance_note)} | <b>Human Verification:</b> {escape(verification_note)}", body_style),
                Spacer(1, 4),
                Paragraph(f"<b>Description:</b> {escape(str(f.get('description', '')))}", body_style),
                Spacer(1, 4),
                Paragraph("<b>Scanner Evidence (Observed Fact):</b>", bold_body),
                Paragraph(evidence_html, code_style),
                Spacer(1, 4),
                Paragraph(f"<b>Remediation Guidance:</b><br/>{escape(str(remediation_text)).replace(chr(10), '<br/>')}", body_style),
            ]
            if explanation:
                disclaimer = (
                    "Note: Generated from deterministic SENTRA rules and observed scanner facts; human verification is still required before production changes."
                    if proc_status == "DETERMINISTIC"
                    else "Note: AI-generated interpretation separate from raw scanner evidence; requires human verification and does not confirm unverified vulnerabilities."
                )
                detail_blocks.extend([
                    Spacer(1, 4),
                    Paragraph(f"<b>Analysis Source:</b> {escape(source_label)} ({escape(disclaimer)})", body_style),
                    Paragraph(f"<b>Plain-Language Explanation:</b> {escape(str(explanation))}", body_style),
                    Paragraph(f"<b>Potential Impact:</b> {escape(str(impact))}", body_style),
                ])
                if pending_secs:
                    detail_blocks.append(Paragraph(f"<b>Unresolved / Pending Sections:</b> {escape(', '.join(str(s) for s in pending_secs))}", body_style))
                if missing_info:
                    detail_blocks.append(Paragraph(f"<b>Missing Evidence / Limitations:</b> {escape(str(missing_info))}", body_style))
            else:
                detail_blocks.append(
                    Paragraph("<b>Analysis Status:</b> AI explanation unavailable / pending — original scanner evidence is preserved above for human review.", body_style)
                )
            detail_blocks.append(Spacer(1, 10))
            story.append(KeepTogether(detail_blocks))

    # 6. Disclaimers & Methodology
    story.append(Spacer(1, 10))
    story.append(Paragraph("4. Scope & Legal Disclaimers", h2_style))
    story.append(Paragraph(
        "This security assessment was executed strictly against an authorized scope using non-intrusive discovery and checks. "
        "Automated tools may not detect every potential weakness. Results should be verified by a qualified security professional "
        "before making significant production changes. Remediation guidance is provided for defensive authorization only.",
        body_style
    ))

    doc.build(story)
    return buffer.getvalue()
