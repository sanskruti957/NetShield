
import subprocess
import xml.etree.ElementTree as ET


def scan_ports(target="127.0.0.1", port_range="1-1000"):

    command = [
        "nmap",
        "-sT",
        "-sV",
        "-p", port_range,
        "-oX", "-",
        target
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=120
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

    root = ET.fromstring(result.stdout)
    host = root.find("host")

    if host is None:
        return {
            "target": target,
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
        "target": target,
        "status": host_status,
        "ports": ports_data
    }


if __name__ == "__main__":
    scan_result = scan_ports()

    print("\nNETSHIELD - PORT SCAN RESULTS")
    print("--------------------------------")
    print("Target:", scan_result["target"])
    print("Host Status:", scan_result["status"])

    if scan_result["ports"]:
        for port in scan_result["ports"]:
            print(
                f"Port: {port['port']} | "
                f"State: {port['state']} | "
                f"Service: {port['service']}"
            )
    else:
        print("No open ports detected.")

