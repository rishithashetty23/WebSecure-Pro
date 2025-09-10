import json
import csv
import io
from datetime import datetime
from reportlab.lib.pagesizes import letter, A4
from reportlab.pdfgen import canvas
from reportlab.lib.units import inch
from reportlab.lib.colors import HexColor, black, red, orange, blue
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.platypus.tableofcontents import TableOfContents
import logging

logger = logging.getLogger(__name__)

class ReportGenerator:
    """Generate various report formats for vulnerability scans"""
    
    def __init__(self):
        self.colors = {
            'critical': HexColor('#8B0000'),
            'high': HexColor('#FF0000'),
            'medium': HexColor('#FFA500'),
            'low': HexColor('#FFFF00'),
            'info': HexColor('#0000FF')
        }
    
    def generate_pdf_report(self, scan):
        """Generate comprehensive PDF report"""
        try:
            buffer = io.BytesIO()
            doc = SimpleDocTemplate(buffer, pagesize=A4)
            story = []
            styles = getSampleStyleSheet()
            
            # Custom styles
            title_style = ParagraphStyle(
                'CustomTitle',
                parent=styles['Heading1'],
                fontSize=24,
                spaceAfter=30,
                textColor=HexColor('#2E86AB')
            )
            
            heading_style = ParagraphStyle(
                'CustomHeading',
                parent=styles['Heading2'],
                fontSize=16,
                spaceAfter=12,
                textColor=HexColor('#2E86AB')
            )
            
            # Title Page
            story.append(Paragraph("WebSecure Pro", title_style))
            story.append(Paragraph("Vulnerability Assessment Report", styles['Heading2']))
            story.append(Spacer(1, 20))
            
            # Executive Summary
            story.append(Paragraph("Executive Summary", heading_style))
            summary_data = [
                ['Scan ID:', str(scan.id)],
                ['Target URL:', scan.target_url],
                ['Scan Type:', scan.scan_type.title()],
                ['Started:', scan.started_at.strftime('%Y-%m-%d %H:%M:%S') if scan.started_at else 'N/A'],
                ['Completed:', scan.completed_at.strftime('%Y-%m-%d %H:%M:%S') if scan.completed_at else 'N/A'],
                ['Status:', scan.status.value.title()],
                ['Total Vulnerabilities:', str(scan.total_vulnerabilities)]
            ]
            
            summary_table = Table(summary_data, colWidths=[2*inch, 4*inch])
            summary_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), HexColor('#E8F4FD')),
                ('TEXTCOLOR', (0, 0), (-1, -1), black),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                ('GRID', (0, 0), (-1, -1), 1, black)
            ]))
            story.append(summary_table)
            story.append(Spacer(1, 20))
            
            # Vulnerability Summary
            story.append(Paragraph("Vulnerability Summary", heading_style))
            vuln_summary_data = [
                ['Severity', 'Count'],
                ['Critical', str(scan.critical_count)],
                ['High', str(scan.high_risk_count)],
                ['Medium', str(scan.medium_risk_count)],
                ['Low', str(scan.low_risk_count)],
                ['Info', str(scan.info_count)]
            ]
            
            vuln_summary_table = Table(vuln_summary_data, colWidths=[2*inch, 1*inch])
            vuln_summary_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), HexColor('#2E86AB')),
                ('TEXTCOLOR', (0, 0), (-1, 0), HexColor('#FFFFFF')),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                ('GRID', (0, 0), (-1, -1), 1, black),
                ('BACKGROUND', (0, 1), (-1, 1), HexColor('#FFE6E6')),  # Critical
                ('BACKGROUND', (0, 2), (-1, 2), HexColor('#FFCCCC')),  # High
                ('BACKGROUND', (0, 3), (-1, 3), HexColor('#FFE6CC')),  # Medium
                ('BACKGROUND', (0, 4), (-1, 4), HexColor('#FFFFCC')),  # Low
                ('BACKGROUND', (0, 5), (-1, 5), HexColor('#E6E6FF'))   # Info
            ]))
            story.append(vuln_summary_table)
            story.append(Spacer(1, 20))
            
            # Detailed Vulnerabilities
            vulnerabilities = scan.vulnerabilities.order_by(
                scan.vulnerabilities.class_.severity.desc(),
                scan.vulnerabilities.class_.discovered_at.desc()
            ).limit(50).all()
            
            if vulnerabilities:
                story.append(Paragraph("Detailed Vulnerability Findings", heading_style))
                
                for i, vuln in enumerate(vulnerabilities, 1):
                    # Vulnerability header
                    vuln_title = f"{i}. [{vuln.severity.value.upper()}] {vuln.title}"
                    story.append(Paragraph(vuln_title, styles['Heading3']))
                    
                    # Vulnerability details
                    vuln_details = [
                        ['Type:', vuln.vulnerability_type.value.replace('_', ' ').title()],
                        ['Severity:', vuln.severity.value.title()],
                        ['Affected URL:', vuln.affected_url or 'N/A'],
                        ['Parameter:', vuln.parameter_name or 'N/A'],
                        ['CVSS Score:', str(vuln.cvss_score) if vuln.cvss_score else 'N/A'],
                        ['CWE ID:', str(vuln.cwe_id) if vuln.cwe_id else 'N/A']
                    ]
                    
                    details_table = Table(vuln_details, colWidths=[1.5*inch, 4.5*inch])
                    details_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (0, -1), HexColor('#F0F0F0')),
                        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                        ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
                        ('FONTSIZE', (0, 0), (-1, -1), 9),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
                        ('GRID', (0, 0), (-1, -1), 0.5, HexColor('#CCCCCC'))
                    ]))
                    story.append(details_table)
                    
                    # Description
                    if vuln.description:
                        story.append(Paragraph("<b>Description:</b>", styles['Normal']))
                        story.append(Paragraph(vuln.description, styles['Normal']))
                    
                    # Remediation
                    if vuln.remediation:
                        story.append(Paragraph("<b>Remediation:</b>", styles['Normal']))
                        story.append(Paragraph(vuln.remediation, styles['Normal']))
                    
                    story.append(Spacer(1, 15))
            
            # Recommendations
            story.append(Paragraph("General Recommendations", heading_style))
            recommendations = [
                "Implement a regular vulnerability scanning schedule",
                "Prioritize fixing critical and high-severity vulnerabilities",
                "Keep all software and frameworks

