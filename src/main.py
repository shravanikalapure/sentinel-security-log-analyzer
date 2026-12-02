import csv
import json
import os
import re
from datetime import datetime, timedelta

LOG_FILE = "data/auth.log"
FAILED_LOGIN_THRESHOLD = 3
TIME_WINDOW_MINUTES = 5


def parse_log_line(line):
    pattern = r"^(\S+) sshd\[\d+\]: (Failed|Accepted) password for (\S+) from ([\d.]+)"

    match = re.search(pattern, line)

    if match:
        timestamp = datetime.strptime(
            match.group(1),
            "%Y-%m-%dT%H:%M:%SZ"
        )

        return {
            "timestamp": timestamp,
            "status": match.group(2),
            "username": match.group(3),
            "ip_address": match.group(4)
        }

    return None


def read_logs():
    events = []

    with open(LOG_FILE, "r") as file:
        for line in file:
            event = parse_log_line(line.strip())

            if event:
                events.append(event)

    return events



def detect_brute_force(events):
    failed_by_ip = {}

    # Group failed login attempts by IP
    for event in events:
        if event["status"] == "Failed":
            ip = event["ip_address"]

            if ip not in failed_by_ip:
                failed_by_ip[ip] = []

            failed_by_ip[ip].append(event)

    alerts = []

    # Analyze each IP separately
    for ip, failures in failed_by_ip.items():

        failures.sort(key=lambda item: item["timestamp"])

        best_window = None

        # Examine five-minute windows
        for i, event in enumerate(failures):
            start_time = event["timestamp"]
            end_time = start_time + timedelta(
                minutes=TIME_WINDOW_MINUTES
            )

            matching = [
                item for item in failures
                if start_time <= item["timestamp"] <= end_time
            ]

            if len(matching) >= FAILED_LOGIN_THRESHOLD:

                if (
                    best_window is None
                    or len(matching) > best_window["failed_attempts"]
                ):
                    last_failure = matching[-1]["timestamp"]

                    successful_after = any(
                        item["ip_address"] == ip
                        and item["status"] == "Accepted"
                        and last_failure < item["timestamp"] <= end_time
                        for item in events
                    )

                    best_window = {
                        "ip_address": ip,
                        "failed_attempts": len(matching),
                        "successful_after_failures": successful_after
                    }

        if best_window:
            alerts.append(best_window)

    return alerts


def generate_reports(alerts):
    os.makedirs("reports", exist_ok=True)

    report_data = []

    for alert in alerts:
        severity = (
            "HIGH"
            if alert["successful_after_failures"]
            else "MEDIUM"
        )

        detection = (
            "Successful login after repeated failures"
            if alert["successful_after_failures"]
            else "Repeated failed login attempts"
        )

        report_data.append({
            "ip_address": alert["ip_address"],
            "failed_attempts": alert["failed_attempts"],
            "time_window_minutes": TIME_WINDOW_MINUTES,
            "severity": severity,
            "detection": detection
        })

    # Generate CSV report
    csv_file = "reports/security_report.csv"

    with open(csv_file, "w", newline="") as file:
        fieldnames = [
            "ip_address",
            "failed_attempts",
            "time_window_minutes",
            "severity",
            "detection"
        ]

        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(report_data)

    # Generate JSON report
    json_file = "reports/security_report.json"

    with open(json_file, "w") as file:
        json.dump(report_data, file, indent=4)

    print("\n===== REPORT GENERATION =====")
    print(f"CSV report generated: {csv_file}")
    print(f"JSON report generated: {json_file}")

def main():
    events = read_logs()

    print("\n===== SENTINEL SECURITY LOG ANALYZER =====")
    print(f"Total log entries parsed: {len(events)}")

    alerts = detect_brute_force(events)
    generate_reports(alerts)

    print("\n===== TIME-BASED DETECTION RESULTS =====")

    for alert in alerts:
        print(f"\nSuspicious IP: {alert['ip_address']}")
        print(f"Failed attempts within window: {alert['failed_attempts']}")

        if alert["successful_after_failures"]:
            print("Severity: HIGH")
            print("Alert: Successful login after repeated failures")
        else:
            print("Severity: MEDIUM")
            print("Alert: Repeated failed login attempts")

    print(f"\nTotal alerts: {len(alerts)}")


if __name__ == "__main__":
    main()


