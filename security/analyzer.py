
def analyze_ports(scan_result):

    findings = []

    for port in scan_result["ports"]:

        port_number = int(port["port"])
        service = port["service"]
        state = port["state"]

        if state != "open":
            continue

        if port_number == 21:
            findings.append({
                "port": port_number,
                "service": service,
                "risk": "High",
                "finding": "FTP service detected.",
                "recommendation": "Prefer secure file transfer such as SFTP."
            })

        elif port_number == 23:
            findings.append({
                "port": port_number,
                "service": service,
                "risk": "High",
                "finding": "Telnet service detected.",
                "recommendation": "Disable Telnet and use SSH."
            })

        elif port_number == 22:
            findings.append({
                "port": port_number,
                "service": service,
                "risk": "Medium",
                "finding": "SSH remote access is available.",
                "recommendation": "Use strong authentication and restrict access."
            })

        elif port_number == 3306:
            findings.append({
                "port": port_number,
                "service": service,
                "risk": "High",
                "finding": "MySQL database service is available.",
                "recommendation": "Restrict database access to trusted systems."
            })

        elif port_number == 80:
            findings.append({
                "port": port_number,
                "service": service,
                "risk": "Low",
                "finding": "HTTP web service is available.",
                "recommendation": "Use HTTPS where appropriate."
            })

        else:
            findings.append({
                "port": port_number,
                "service": service,
                "risk": "Informational",
                "finding": "An open service was detected.",
                "recommendation": "Verify that this service is required and properly secured."
            })

    return findings

