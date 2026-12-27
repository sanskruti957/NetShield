
import socket
import subprocess
import ipaddress
import platform


def get_network_info():

    info = {
        "hostname": socket.gethostname(),
        "interface": "Unavailable",
        "ip_address": "Unavailable",
        "subnet_mask": "Unavailable",
        "network": "Unavailable",
        "prefix_length": "Unavailable",
        "default_gateway": "Unavailable"
    }

    if platform.system() != "Darwin":
        raise RuntimeError(
            "This version currently supports macOS."
        )

    try:
        # Find the default network route
        route_result = subprocess.run(
            ["route", "-n", "get", "default"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True
        )

        for line in route_result.stdout.splitlines():
            if "interface:" in line:
                info["interface"] = line.split(":")[1].strip()

            elif "gateway:" in line:
                info["default_gateway"] = line.split(":")[1].strip()

        # Read network interface details
        ifconfig_result = subprocess.run(
            ["ifconfig", info["interface"]],
            capture_output=True,
            text=True,
            timeout=10,
            check=True
        )

        for line in ifconfig_result.stdout.splitlines():

            line = line.strip()

            if line.startswith("inet "):
                parts = line.split()

                ip_address = parts[1]
                netmask_hex = parts[3]

                # Convert hexadecimal subnet mask to normal format
                netmask_number = int(netmask_hex, 16)

                subnet_mask = str(
                    ipaddress.IPv4Address(netmask_number)
                )

                network = ipaddress.IPv4Network(
                    f"{ip_address}/{subnet_mask}",
                    strict=False
                )

                info["ip_address"] = ip_address
                info["subnet_mask"] = subnet_mask
                info["network"] = str(network.network_address)
                info["prefix_length"] = network.prefixlen

                break

    except (subprocess.SubprocessError, ValueError, OSError) as error:
        info["error"] = str(error)

    return info


if __name__ == "__main__":

    network = get_network_info()

    print("\nNETSHIELD - NETWORK INFORMATION")
    print("--------------------------------")

    for key, value in network.items():
        print(f"{key.replace('_', ' ').title()}: {value}")

