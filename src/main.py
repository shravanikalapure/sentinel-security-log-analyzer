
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
    failed_events = [
        event for event in events
        if event["status"] == "Failed"
    ]

    alerts = []

    for event in failed_events:
        start_time = event["timestamp"]
        end_time = start_time + timedelta(
            minutes=TIME_WINDOW_MINUTES
        )

        matching_failures = [
            item for item in failed_events
            if item["ip_address"] == event["ip_address"]
            and start_time <= item["timestamp"] <= end_time
        ]

        if len(matching_failures) >= FAILED_LOGIN_THRESHOLD:
            ip = event["ip_address"]

            if not any(alert["ip_address"] == ip for alert in alerts):
                successful_after = any(
                    item["ip_address"] == ip
                    and item["status"] == "Accepted"
                    and item["timestamp"] > start_time
                    and item["timestamp"] <= end_time
                    for item in events
                )

                alerts.append({
                    "ip_address": ip,
                    "failed_attempts": len(matching_failures),
                    "successful_after_failures": successful_after
                })

    return alerts


def main():
    events = read_logs()

    print("\n===== SENTINEL SECURITY LOG ANALYZER =====")
    print(f"Total log entries parsed: {len(events)}")

    alerts = detect_brute_force(events)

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


