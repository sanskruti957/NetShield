
import json
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


def safe_text(value, default="Unknown"):
    if value is None or value == "":
        value = default
    return escape(str(value))


def parse_data(value):
    """Convert JSON text into Python data when necessary."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return [value] if value else []

    return value if value is not None else []


def create_pdf_report(scan):

    # SQLite Row objects do not have the dictionary .get() method.
    scan = dict(scan)

    output = BytesIO()

    document = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#075985"),
        spaceAfter=15
    )

    heading_style = ParagraphStyle(
        "ReportHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#075985"),
        spaceBefore=12,
        spaceAfter=8
    )

    normal_style = styles["BodyText"]
    story = []

    def paragraph(value):
        return Paragraph(safe_text(value), normal_style)

    # 1. Report heading
    story.append(Paragraph("NETSHIELD", title_style))
    story.append(
        Paragraph(
            "Network Security Assessment Report",
            styles["Heading2"]
        )
    )
    story.append(Spacer(1, 15))

    # 2. Scan information
    story.append(Paragraph("1. Scan Information", heading_style))

    scan_data = [
        ["Scan ID", safe_text(scan.get("id"))],
        ["Target IP", safe_text(scan.get("target"))],
        ["Host Status", safe_text(scan.get("host_status"))],
        ["Scan Date", safe_text(scan.get("scan_date"))],
        ["Open Ports", safe_text(scan.get("open_ports"), "0")]
    ]

    table = Table(scan_data, colWidths=[45 * mm, 115 * mm])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E0F2FE")),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#075985")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(table)
    story.append(Spacer(1, 15))

    # 3. Port scan results
    story.append(Paragraph("2. Port Scan Results", heading_style))

    port_data = [["Port", "Protocol", "State", "Service"]]
    ports = parse_data(scan.get("ports_data"))

    if isinstance(ports, dict):
        ports = [ports]

    for port in ports:

        if isinstance(port, dict):
            port_data.append([
                safe_text(port.get("port")),
                safe_text(port.get("protocol")),
                safe_text(port.get("state")),
                safe_text(port.get("service"), "unknown")
            ])

        else:
            port_string = str(port)
            parts = port_string.split("/")

            port_number = parts[0] if parts else port_string
            protocol = parts[1] if len(parts) > 1 else "Unknown"

            port_data.append([
                safe_text(port_number),
                safe_text(protocol),
                "open",
                "Unknown"
            ])

    if len(port_data) == 1:
        port_data.append(["-", "-", "-", "No ports reported"])

    port_table = Table(
        port_data,
        colWidths=[30 * mm, 35 * mm, 35 * mm, 60 * mm],
        repeatRows=1
    )

    port_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#075985")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(port_table)
    story.append(Spacer(1, 15))

    # 4. Security findings
    story.append(Paragraph("3. Security Analysis", heading_style))

    findings = parse_data(scan.get("findings_data"))

    if isinstance(findings, dict):
        findings = [findings]

    if findings:

        for index, finding in enumerate(findings, start=1):

            if isinstance(finding, dict):

                story.append(
                    Paragraph(
                        f"Finding {index}: "
                        f"{safe_text(finding.get('finding'), 'Security observation')}",
                        styles["Heading3"]
                    )
                )

                story.append(paragraph(
                    f"Risk: {finding.get('risk', 'Unknown')}"
                ))

                story.append(paragraph(
                    f"Port: {finding.get('port', 'Unknown')}"
                ))

                story.append(paragraph(
                    f"Service: {finding.get('service', 'Unknown')}"
                ))

                story.append(paragraph(
                    f"Recommendation: {finding.get('recommendation', 'None')}"
                ))

            else:
                story.append(
                    Paragraph(
                        f"Finding {index}",
                        styles["Heading3"]
                    )
                )
                story.append(paragraph(finding))

            story.append(Spacer(1, 8))

    else:
        story.append(
            paragraph("No open services requiring analysis were found.")
        )

    # 5. Educational notes
    story.append(Spacer(1, 15))
    story.append(Paragraph("4. Report Notes", heading_style))

    story.append(paragraph(
        "This report is generated by NetShield, an educational "
        "network security assessment project."
    ))

    story.append(paragraph(
        "Risk levels are based on predefined project rules. "
        "They are indicators for learning and do not prove that "
        "a system contains a vulnerability."
    ))

    document.build(story)

    output.seek(0)
    return output.getvalue()
