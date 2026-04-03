import datetime
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT

def generate_pdf_report(filename, results, target_ip, os_detected):
    doc = SimpleDocTemplate(filename, pagesize=letter, rightMargin=50, leftMargin=50, topMargin=50, bottomMargin=50)
    elements = []
    
    styles = getSampleStyleSheet()
    
    # Custom Styles
    title_style = ParagraphStyle(
        'MainTitle',
        parent=styles['Title'],
        fontSize=24,
        textColor=colors.HexColor("#2C3E50"),
        spaceAfter=30
    )
    
    header_style = ParagraphStyle(
        'SectionHeader',
        parent=styles['Heading2'],
        fontSize=16,
        textColor=colors.HexColor("#2980B9"),
        spaceBefore=20,
        spaceAfter=10
    )
    
    sub_header_style = ParagraphStyle(
        'SubHeader',
        parent=styles['Heading3'],
        fontSize=12,
        textColor=colors.HexColor("#7F8C8D"),
        spaceAfter=10
    )

    # --- COVER PAGE / HEADER ---
    elements.append(Paragraph("<b>Security Analysis Report</b>", title_style))
    elements.append(Paragraph("AI-Based Smart Port Scanner Executive Summary", sub_header_style))
    elements.append(Spacer(1, 10))
    elements.append(Paragraph(f"<i>Report generated on: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</i>", styles['Normal']))
    elements.append(Spacer(1, 30))

    # --- SCAN SPECIFICATIONS ---
    elements.append(Paragraph("1. Scan Specifications", header_style))
    spec_data = [
        ["Target IP Address:", target_ip],
        ["Detected Operating System:", os_detected],
        ["Total Open Ports Identified:", str(len(results))],
        ["Scanner Version:", "v1.0 (AI-Enhanced)"]
    ]
    spec_table = Table(spec_data, colWidths=[200, 300])
    spec_table.setStyle(TableStyle([
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('TEXTCOLOR', (0, 0), (0, -1), colors.HexColor("#34495E")),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
    ]))
    elements.append(spec_table)
    elements.append(Spacer(1, 25))

    # --- SECURITY SCORE SECTION ---
    risk_counts = {"High": 0, "Medium": 0, "Low": 0, "Unknown": 0}
    for r in results:
        lvl = r.get('risk_level', 'Unknown')
        risk_counts[lvl] = risk_counts.get(lvl, 0) + 1
    
    score_deduction = (risk_counts['High'] * 20) + (risk_counts['Medium'] * 10) + (risk_counts['Low'] * 2)
    final_score = max(0, 100 - score_deduction)
    
    score_color = colors.green
    if final_score < 50: score_color = colors.red
    elif final_score < 80: score_color = colors.orange

    elements.append(Paragraph("2. Security Rating", header_style))
    score_paragraph = Paragraph(f"<font size='40' color='{score_color}'>{final_score}/100</font>", styles['Title'])
    elements.append(score_paragraph)
    elements.append(Paragraph("Overall Security Posture Score", ParagraphStyle('CenterLabel', parent=styles['Normal'], alignment=TA_CENTER)))
    elements.append(Spacer(1, 20))

    # Risk Table
    risk_summary_data = [
        ["Severity", "Count", "Action Required"],
        ["Critical/High", str(risk_counts['High']), "Immediate Investigation"],
        ["Medium", str(risk_counts['Medium']), "Scheduled Patching"],
        ["Low", str(risk_counts['Low']), "Routine Monitoring"],
        ["Unknown", str(risk_counts['Unknown']), "Manual Verification"]
    ]
    rst = Table(risk_summary_data, colWidths=[100, 100, 200])
    rst.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#34495E")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('GRID', (0, 0), (-1, -1), 1, colors.grey),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
    ]))
    elements.append(rst)
    elements.append(Spacer(1, 30))

    # --- DETAILED FINDINGS ---
    elements.append(Paragraph("3. Detailed Findings", header_style))
    
    table_data = [['Port', 'Service', 'Risk Level', 'Mitigation Recommendation']]
    for res in results:
        risk_lvl = res['risk_level']
        risk_color = colors.black
        if risk_lvl == "High": risk_color = colors.red
        elif risk_lvl == "Medium": risk_color = colors.orange
        elif risk_lvl == "Low": risk_color = colors.green

        table_data.append([
            res['port'],
            res['service'],
            Paragraph(f"<font color='{risk_color}'><b>{risk_lvl}</b></font>", styles['Normal']),
            Paragraph(res['mitigation'], styles['Normal'])
        ])
    
    t = Table(table_data, colWidths=[40, 70, 70, 320])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#BDC3C7")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.black),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
        ('TOPPADDING', (0, 0), (-1, -1), 10),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    elements.append(t)
    
    # --- TECHNICAL DEEP DIVE ---
    elements.append(PageBreak())
    elements.append(Paragraph("4. Technical Vulnerability Deep Dive", header_style))
    
    for res in results:
        elements.append(Paragraph(f"Port {res['port']} - {res['service']}", ParagraphStyle('FindHead', parent=styles['Heading3'], textColor=colors.HexColor("#2C3E50"))))
        
        detail_data = [
            ["Description:", Paragraph(res.get('description', 'Standard network service detected.'), styles['Normal'])],
            ["Security Impact:", Paragraph(res.get('impact', 'Potential attack vector for unauthorized access.'), styles['Normal'])],
            ["Banner Grabbed:", Paragraph(f"<code>{res.get('banner', 'No banner detected')}</code>", styles['Normal'])],
            ["Mitigation Strategy:", Paragraph(res['mitigation'], styles['Normal'])]
        ]
        
        dt = Table(detail_data, colWidths=[120, 380])
        dt.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
            ('LINEBELOW', (0, -1), (-1, -1), 0.5, colors.lightgrey),
        ]))
        elements.append(dt)
        elements.append(Spacer(1, 15))

    doc.build(elements)
    print(f"Detailed Report generated successfully: {filename}")
