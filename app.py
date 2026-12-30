
from datetime import datetime
from zoneinfo import ZoneInfo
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

from flask_login import (
    LoginManager,
    login_required,
    current_user
)

from flask_wtf.csrf import CSRFProtect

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
from auth.routes import auth, load_user


# --------------------------------------------------
# FLASK APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "netshield-development-key-change-before-deployment"
)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(
    os.environ.get("RENDER")
)

csrf = CSRFProtect(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "auth.login"
login_manager.session_protection = "strong"


@login_manager.user_loader
def user_loader(user_id):
    return load_user(user_id)


app.register_blueprint(auth)

DEMO_MODE = (
    os.environ.get("NETSHIELD_DEMO_MODE", "false").lower()
    == "true"
)

init_db()


# --------------------------------------------------
# SCAN INPUT VALIDATION
# --------------------------------------------------

def validate_scan_input(target, port_range):

    # Check that the target is an IP address.
    if target.lower() == "localhost":
        target = "127.0.0.1"

    try:
        ip = ipaddress.ip_address(target)

    except ValueError:
        raise ValueError(
            "Enter a valid IPv4 address. "
            "Domain scanning is disabled until ownership verification "
            "is implemented."
        )

    # This version supports IPv4 only.
    if ip.version != 4:
        raise ValueError("Only IPv4 addresses are supported.")

    # Allow loopback and private network addresses only.
    if not (
        ip.is_loopback or ip.is_private
    ):
        raise ValueError(
            "For local development, only your own computer "
            "or private network IP addresses can be scanned."
        )

    # Reject special-purpose addresses.
    if (
        ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise ValueError("This IP address cannot be scanned.")

    # Validate the port range.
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

    except (ValueError, TypeError):
        raise ValueError(
            "Enter a valid port or range, such as 80 or 1-1000."
        )

    if not (
        1 <= start_port <= 65535
        and 1 <= end_port <= 65535
    ):
        raise ValueError(
            "Ports must be between 1 and 65535."
        )

    if start_port > end_port:
        raise ValueError(
            "Starting port cannot be greater than ending port."
        )

    # Limit each scan to a maximum of 1000 ports.
    if end_port - start_port + 1 > 1000:
        raise ValueError(
            "Maximum 1000 ports are allowed per scan."
        )

    return f"{start_port}-{end_port}"


# --------------------------------------------------
# SAVE SCAN IN DATABASE
# --------------------------------------------------

def store_scan(scan_result, findings):

    ports = scan_result.get("ports", [])

    open_ports = [
        port["port"]
        for port in ports
        if port.get("state") == "open"
    ]

    scan_time = datetime.now(
        ZoneInfo("Asia/Kolkata")
    ).strftime("%Y-%m-%d %H:%M:%S")

    database_result = {
        "target": scan_result.get("target", ""),
        "host_status": scan_result.get("status", "Unknown"),
        "scan_date": scan_time,
        "open_ports": open_ports,
        "ports_data": ports
    }

    return save_scan(
        database_result,
        findings,
        int(current_user.id)
    )


# --------------------------------------------------
# DEMONSTRATION DATA
# --------------------------------------------------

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


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.route("/health")
def health():

    return "NetShield is running", 200


# --------------------------------------------------
# MAIN DASHBOARD
# --------------------------------------------------

@app.route("/", methods=["GET", "POST"])
@login_required
def dashboard():

    scan_result = None
    findings = None
    error = None
    latest_scan_id = None

    target_value = "127.0.0.1"
    port_range_value = "1-1000"

    # Network information.
    if DEMO_MODE:

        network_info = get_demo_network_info()

    elif os.environ.get("RENDER"):

        network_info = {
            "hostname": "NetShield Scanner Server",
            "interface": "Hosted Environment",
            "ip_address": "Not available",
            "subnet_mask": "Not available",
            "network": "Not available",
            "prefix_length": "Not available",
            "default_gateway": "Not available",
            "error": (
                "Visitor's local network information "
                "is not accessible."
            )
        }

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

    # Process scan form.
    if request.method == "POST":

        if DEMO_MODE:

            try:
                scan_result = get_demo_scan()
                findings = analyze_ports(scan_result)

                latest_scan_id = store_scan(
                    scan_result,
                    findings
                )

            except Exception as e:
                error = str(e)

        else:

            target_value = request.form.get(
                "target", ""
            ).strip()

            port_range_value = request.form.get(
                "port_range", ""
            ).strip()

            try:

                # Live scanning is disabled on Render
                # until actual target ownership verification exists.
                if os.environ.get("RENDER"):
                    raise ValueError(
                        "Live scanning is not enabled on the hosted "
                        "version yet. Target ownership verification "
                        "is required."
                    )

                valid_port_range = validate_scan_input(
                    target_value,
                    port_range_value
                )

                scan_result = scan_ports(
                    target_value,
                    valid_port_range
                )

                findings = analyze_ports(scan_result)

                latest_scan_id = store_scan(
                    scan_result,
                    findings
                )

            except Exception as e:

                error = str(e)

    # Retrieve only this user's scan history.
    history = get_scan_history(
        int(current_user.id)
    )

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


# --------------------------------------------------
# PDF REPORT DOWNLOAD
# --------------------------------------------------

@app.route("/report/<int:scan_id>")
@login_required
def download_report(scan_id):

    scan = get_scan_by_id(
        scan_id,
        int(current_user.id)
    )

    if scan is None:
        abort(404)

    pdf_data = create_pdf_report(scan)

    return send_file(
        BytesIO(pdf_data),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"netshield_scan_{scan_id}.pdf"
    )


# --------------------------------------------------
# APPLICATION START
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False
    )
