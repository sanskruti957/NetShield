# NetShield – Network Security Assessment System

## 1. Project Overview

NetShield is a Python-based Network Security Assessment System designed to collect network information, scan authorised computers for open ports, analyse detected services and identify potential security concerns.

It provides a web-based dashboard where users can perform network scans, view security findings, maintain scan history and download PDF reports.

## 2. Objectives

- Collect basic network configuration information.
- Identify open ports on authorised devices.
- Detect services running on open ports.
- Analyse potential security risks.
- Display scan results through a web dashboard.
- Store previous scan records.
- Generate downloadable PDF reports.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Flask | Web application framework |
| Nmap | Network and port scanning |
| SQLite | Database management |
| ReportLab | PDF report generation |
| HTML | Dashboard structure |
| CSS | Dashboard design |

## 4. Main Features

### A. Network Information
Displays hostname, local IP address, network interface, subnet mask, network address, CIDR prefix and default gateway.

### B. Port Scanning
Uses Nmap to scan a specified IP address and port range on an authorised device.

### C. Security Analysis
Analyses detected open ports using predefined rules and assigns educational risk categories.

### D. Security Risk Summary
Displays findings under four categories:
- High Risk
- Medium Risk
- Low Risk
- Informational

### E. Scan History
Stores previous scans in an SQLite database so users can review earlier results.

### F. PDF Report Generation
Generates downloadable PDF reports containing scan information, port results, security analysis and recommendations.

## 5. Working Process

1. User opens the NetShield dashboard.
2. The application collects local network information.
3. User enters an authorised target IP address.
4. User specifies a port range.
5. NetShield validates the input.
6. Nmap performs the port scan.
7. Python analyses the scan results.
8. Findings are displayed on the dashboard.
9. Scan details are saved in SQLite.
10. User can download a PDF report.

## 6. Project Structure

```text
NetShield/
│
├── app.py
├── netshield.db
│
├── network/
│   ├── network_info.py
│   └── port_scanner.py
│
├── security/
│   ├── analyzer.py
│   ├── database.py
│   └── report.py
│
├── templates/
│   └── index.html
│
├── static/
│   └── css/
│       └── style.css
│
├── scans/
├── reports/
└── README.md
```

## 7. Security and Limitations

- Scanning should only be performed on devices owned by the user or explicitly authorised for testing.
- The application currently supports IPv4 targets.
- The application limits scanning to localhost and private IPv4 address ranges.
- Risk categories are based on predefined educational rules.
- An open port does not automatically indicate a vulnerability.
- NetShield is an educational network assessment tool, not a complete professional vulnerability scanner.

## 8. Future Scope

- Advanced network monitoring.
- More detailed service analysis.
- Improved security recommendations.
- Network device inventory.
- Additional security assessment modules.

## 9. Conclusion

NetShield demonstrates the practical application of computer networking and ethical hacking concepts. It combines network information collection, Nmap-based port scanning, security analysis, database management and PDF reporting in a single web application.

**Project:** NetShield v1.0  
**Category:** Network Security Assessment System