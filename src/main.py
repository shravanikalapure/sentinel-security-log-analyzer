
import re

LOG_FILE = "data/auth.log"
FAILED_LOGIN_THRESHOLD = 3


def parse_log_line(line):
    pattern = r"^(\S+) sshd\[\d+\]: (Failed|Accepted) password for (\S+) from ([\d.]+)"

    match = re.search(pattern, line)

    if match:
        return {
            "timestamp": match.group(1),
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


def detect_suspicious_ips(events):
    ip_activity = {}

    for event in events:
        ip = event["ip_address"]

        if ip not in ip_activity:
            ip_activity[ip] = {
                "failed": 0,
                "successful": 0
            }

        if event["status"] == "Failed":
            ip_activity[ip]["failed"] += 1
        elif event["status"] == "Accepted":
            ip_activity[ip]["successful"] += 1

    print("\n===== SUSPICIOUS LOGIN ANALYSIS =====")

    alerts_found = 0

    for ip, activity in ip_activity.items():
        failed = activity["failed"]
        successful = activity["successful"]

        if failed >= FAILED_LOGIN_THRESHOLD:
            alerts_found += 1

            print(f"\nSuspicious IP: {ip}")
            print(f"Failed attempts: {failed}")
            print(f"Successful logins: {successful}")

            if successful > 0:
                print("Severity: HIGH")
                print("Alert: Successful login after repeated failures")
            else:
                print("Severity: MEDIUM")
                print("Alert: Repeated failed login attempts")

    if alerts_found == 0:
        print("No suspicious activity detected.")

    print(f"\nTotal suspicious IPs: {alerts_found}")


def main():
    events = read_logs()

    print("\n===== SENTINEL SECURITY LOG ANALYZER =====")
    print(f"Total log entries parsed: {len(events)}")

    detect_suspicious_ips(events)


if __name__ == "__main__":
    main()


