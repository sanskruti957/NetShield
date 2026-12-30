
import ipaddress
import subprocess
import xml.etree.ElementTree as ET


def scan_ports(
    target="127.0.0.1",
    port_range="1-1000",
    authorization_verified=False
):
    """Scan an IP address using Nmap."""

    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        raise ValueError("Enter a valid IPv4 or IPv6 address.")

    # Reject unsafe special-purpose destinations.
    if (
        ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or (ip.is_reserved and not ip.is_loopback)
    ):
        raise ValueError("This IP address is not supported.")

    # Public IP scans require verified authorization.
    if not (ip.is_private or ip.is_loopback):
        if not authorization_verified:
            raise PermissionError(
                "Public IP scanning requires verified target authorization."
            )

    # Validate ports.
    try:
        parts = port_range.split("-")

        if len(parts) == 1:
            start_port = end_port = int(parts[0])
        elif len(parts) == 2:
            start_port = int(parts[0])
            end_port = int(parts[1])
        else:
            raise ValueError

    except (ValueError, AttributeError):
        raise ValueError("Use a valid port range, such as 1-1000.")

    if not (1 <= start_port <= end_port <= 65535):
        raise ValueError("Ports must be between 1 and 65535.")

    if end_port - start_port + 1 > 1000:
        raise ValueError("Maximum 1000 ports are allowed per scan.")

    port_range = f"{start_port}-{end_port}"

    command = ["nmap"]

    if ip.version == 6:
        command.append("-6")

    command.extend([
        "-sT",
        "-sV",
        "-p", port_range,
        "-oX", "-",
        str(ip)
    ])

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError("Scan timed out after 120 seconds.")

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "Nmap scan failed."
        )

    try:
        root = ET.fromstring(result.stdout)
    except ET.ParseError:
        raise RuntimeError("Could not read Nmap scan results.")

    host = root.find("host")

    if host is None:
        return {
            "target": str(ip),
            "status": "Unknown",
            "ports": []
        }

    status_element = host.find("status")

    host_status = (
        status_element.get("state")
        if status_element is not None
        else "Unknown"
    )

    ports_data = []

    for port in host.findall("./ports/port"):

        state_element = port.find("state")
        service_element = port.find("service")

        state = (
            state_element.get("state")
            if state_element is not None
            else "unknown"
        )

        service = (
            service_element.get("name")
            if service_element is not None
            else "unknown"
        )

        ports_data.append({
            "port": port.get("portid"),
            "protocol": port.get("protocol"),
            "state": state,
            "service": service
        })

    return {
        "target": str(ip),
        "status": host_status,
        "ports": ports_data
    }


if __name__ == "__main__":

    target = input("Enter your authorised IP address: ").strip()
    port_range = input("Enter port range (example 1-100): ").strip()

    result = scan_ports(target, port_range)

    print("\nNETSHIELD - PORT SCAN RESULTS")
    print("--------------------------------")
    print("Target:", result["target"])
    print("Host Status:", result["status"])

    for port in result["ports"]:
        print(
            f"Port: {port['port']} | "
            f"Protocol: {port['protocol']} | "
            f"State: {port['state']} | "
            f"Service: {port['service']}"
        )

    if not result["ports"]:
        print("No open ports detected.")
