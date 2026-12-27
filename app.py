
import os
import ipaddress

from io import BytesIO

from flask import (
    Flask,
    render_template,
    request,
    send_file,
    abort
)

from network.port_scanner import scan_ports
from network.network_info import get_network_info

from security.analyzer import analyze_ports

from security.database import (
    init_db,
    save_scan,
    get_scan_history,
    get_scan_by_id
)

from security.report import create_pdf_report


app = Flask(__name__)

DEMO_MODE = (
    os.environ.get("NETSHIELD_DEMO_MODE", "false").lower() == "true"
)

init_db()


def validate_scan_input(target, port_range):

    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        raise ValueError("Please enter a valid IP address.")

    if ip.version != 4:
        raise ValueError("Only IPv4 addresses are supported.")

    allowed_networks = [
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16")
    ]

    if not any(ip in network for network in allowed_networks):
        raise ValueError(
            "Only localhost or private network IP addresses are allowed."
        )

    try:
        if "-" in port_range:
            parts = port_range.split("-")

            if len(parts) != 2:
                raise ValueError

            start_port = int(parts[0])
            end_port = int(parts[1])

        else:
            start_port = int(port_range)
            end_port = start_port

    except ValueError:
        raise ValueError("Enter a valid port or port range.")

    if not (1 <= start_port <= 65535):
        raise ValueError("Starting port must be between 1 and 65535.")

    if not (1 <= end_port <= 65535):
        raise ValueError("Ending port must be between 1 and 65535.")

    if start_port > end_port:
        raise ValueError("Starting port cannot exceed ending port.")

    if end_port - start_port > 999:
        raise ValueError("Maximum allowed scan range is 1000 ports.")

    return f"{start_port}-{end_port}"


def get_demo_network_info():

    return {
        "hostname": "NetShield Online Demo",
        "interface": "Demo Environment",
        "ip_address": "192.0.2.10",
        "subnet_mask": "255.255.255.0",
        "network": "192.0.2.0",
        "prefix_length": 24,
        "default_gateway": "Demo Data",
        "error": None
    }


def get_demo_scan():

    return {
        "target": "DEMO - 192.0.2.10",
        "status": "up",
        "ports": [
            {
                "port": "22",
                "protocol": "tcp",
                "state": "open",
                "service": "ssh"
            },
            {
                "port": "80",
                "protocol": "tcp",
                "state": "open",
                "service": "http"
            },
            {
                "port": "3306",
                "protocol": "tcp",
                "state": "open",
                "service": "mysql"
            }
        ]
    }


@app.route("/health")
def health():
    return "NetShield is running", 200


@app.route("/", methods=["GET", "POST"])
def dashboard():

    scan_result = None
    findings = None
    error = None
    latest_scan_id = None

    target_value = "127.0.0.1"
    port_range_value = "1-1000"

    if DEMO_MODE:
        network_info = get_demo_network_info()

    else:
        try:
            network_info = get_network_info()

        except Exception as e:
            network_info = {
                "hostname": "Unavailable",
                "interface": "Unavailable",
                "ip_address": "Unavailable",
                "subnet_mask": "Unavailable",
                "network": "Unavailable",
                "prefix_length": "Unavailable",
                "default_gateway": "Unavailable",
                "error": str(e)
            }

    if request.method == "POST":

        if DEMO_MODE:

            # Use fixed sample data.
            # No visitor-supplied target is scanned.

            scan_result = get_demo_scan()
            findings = analyze_ports(scan_result)

            latest_scan_id = save_scan(
                scan_result,
                findings
            )

        else:

            target_value = request.form.get(
                "target", ""
            ).strip()

            port_range_value = request.form.get(
                "port_range", ""
            ).strip()

            try:

                valid_port_range = validate_scan_input(
                    target_value,
                    port_range_value
                )

                scan_result = scan_ports(
                    target_value,
                    valid_port_range
                )

                findings = analyze_ports(scan_result)

                latest_scan_id = save_scan(
                    scan_result,
                    findings
                )

            except Exception as e:
                error = str(e)

    history = get_scan_history()

    return render_template(
        "index.html",
        network_info=network_info,
        scan_result=scan_result,
        findings=findings,
        error=error,
        history=history,
        target_value=target_value,
        port_range_value=port_range_value,
        latest_scan_id=latest_scan_id,
        demo_mode=DEMO_MODE
    )


@app.route("/report/<int:scan_id>")
def download_report(scan_id):

    scan = get_scan_by_id(scan_id)

    if scan is None:
        abort(404)

    pdf_data = create_pdf_report(scan)

    return send_file(
        BytesIO(pdf_data),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"netshield_scan_{scan_id}.pdf"
    )


if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
