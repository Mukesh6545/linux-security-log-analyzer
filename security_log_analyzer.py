import re
import sys
from collections import Counter


REPORT_FILE = "security_report.txt"


def analyze_log(log_file):
    failed_logins = []
    successful_logins = []
    failed_ips = []

    try:
        with open(log_file, "r") as file:
            for line in file:

                line = line.strip()

                # Detect failed login attempts
                if "Failed password" in line or "authentication failure" in line:

                    username_match = re.search(
                        r"(?:for|user=)\s*(?:invalid user\s+)?([A-Za-z0-9._-]+)",
                        line
                    )

                    ip_match = re.search(
                        r"(?:from|rhost=)\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)",
                        line
                    )

                    username = (
                        username_match.group(1)
                        if username_match
                        else "unknown"
                    )

                    ip_address = (
                        ip_match.group(1)
                        if ip_match
                        else "unknown"
                    )

                    failed_logins.append(
                        (username, ip_address, line)
                    )

                    if ip_address != "unknown":
                        failed_ips.append(ip_address)

                # Detect successful SSH login
                elif "Accepted password" in line:

                    username_match = re.search(
                        r"Accepted password for ([A-Za-z0-9._-]+)",
                        line
                    )

                    ip_match = re.search(
                        r"from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)",
                        line
                    )

                    username = (
                        username_match.group(1)
                        if username_match
                        else "unknown"
                    )

                    ip_address = (
                        ip_match.group(1)
                        if ip_match
                        else "unknown"
                    )

                    successful_logins.append(
                        (username, ip_address, line)
                    )

                # Detect local sessions
                elif "session opened for user" in line:

                    username_match = re.search(
                        r"session opened for user ([A-Za-z0-9._-]+)",
                        line
                    )

                    username = (
                        username_match.group(1)
                        if username_match
                        else "unknown"
                    )

                    successful_logins.append(
                        (username, "local", line)
                    )

    except FileNotFoundError:
        print(f"Error: Log file '{log_file}' not found.")
        sys.exit(1)

    ip_counts = Counter(failed_ips)

    suspicious_ips = {
        ip: count
        for ip, count in ip_counts.items()
        if count >= 3
    }

    print("\n========== LINUX SECURITY LOG ANALYZER ==========")
    print(f"\nLog file: {log_file}")

    print("\n---------- SUMMARY ----------")
    print(f"Failed login attempts     : {len(failed_logins)}")
    print(f"Successful login events   : {len(successful_logins)}")
    print(f"Unique failed-login IPs   : {len(ip_counts)}")

    print("\n---------- FAILED LOGINS ----------")

    if failed_logins:

        for username, ip_address, line in failed_logins:
            print(f"Username: {username} | IP: {ip_address}")
            print(f"Log: {line}")
            print()

    else:
        print("No failed login attempts found.")

    print("\n---------- SUCCESSFUL LOGINS ----------")

    if successful_logins:

        for username, ip_address, line in successful_logins:
            print(f"Username: {username} | Source: {ip_address}")
            print(f"Log: {line}")
            print()

    else:
        print("No successful login events found.")

    print("\n---------- SUSPICIOUS ACTIVITY ----------")

    if suspicious_ips:

        for ip_address, count in suspicious_ips.items():
            print(f"IP Address      : {ip_address}")
            print(f"Failed Attempts : {count}")
            print("Status          : Repeated failed login attempts")
            print()

    else:
        print("No repeated failed login patterns detected.")

    print("Security analysis completed.")

    # Generate security report
    with open(REPORT_FILE, "w") as report:

        report.write("========== LINUX SECURITY ANALYSIS REPORT ==========\n")
        report.write(f"Log file: {log_file}\n")
        report.write("----------------------------------------------------\n")

        report.write(
            f"Failed login attempts   : {len(failed_logins)}\n"
        )

        report.write(
            f"Successful login events : {len(successful_logins)}\n"
        )

        report.write(
            f"Unique failed-login IPs : {len(ip_counts)}\n"
        )

        report.write("\n---------- FAILED LOGINS ----------\n")

        if failed_logins:

            for username, ip_address, line in failed_logins:
                report.write(
                    f"Username: {username} | IP: {ip_address}\n"
                )
                report.write(f"Log: {line}\n\n")

        else:
            report.write("No failed login attempts found.\n")

        report.write("\n---------- SUCCESSFUL LOGINS ----------\n")

        if successful_logins:

            for username, ip_address, line in successful_logins:
                report.write(
                    f"Username: {username} | Source: {ip_address}\n"
                )
                report.write(f"Log: {line}\n\n")

        else:
            report.write("No successful login events found.\n")

        report.write("\n---------- SUSPICIOUS ACTIVITY ----------\n")

        if suspicious_ips:

            for ip_address, count in suspicious_ips.items():
                report.write(f"IP Address      : {ip_address}\n")
                report.write(f"Failed Attempts : {count}\n")
                report.write(
                    "Status          : Repeated failed login attempts\n\n"
                )

        else:
            report.write(
                "No repeated failed login patterns detected.\n"
            )

        report.write("====================================================\n")


    print(f"\nSecurity report saved to: {REPORT_FILE}")


if len(sys.argv) != 2:
    print("Usage: python3 security_log_analyzer.py <log_file>")
    sys.exit(1)


analyze_log(sys.argv[1])
