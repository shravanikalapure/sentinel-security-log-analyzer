
import unittest
from datetime import datetime

from src.main import parse_log_line, detect_brute_force


class TestSentinel(unittest.TestCase):

    def test_parse_valid_log(self):
        line = (
            "2026-12-02T10:01:00Z sshd[101]: "
            "Failed password for admin from 203.0.113.10 "
            "port 50101 ssh2"
        )

        result = parse_log_line(line)

        self.assertIsNotNone(result)
        self.assertEqual(result["status"], "Failed")
        self.assertEqual(result["username"], "admin")
        self.assertEqual(result["ip_address"], "203.0.113.10")

    def test_parse_invalid_log(self):
        line = "This is not a valid SSH authentication log"

        result = parse_log_line(line)

        self.assertIsNone(result)

    def test_detect_brute_force(self):
        events = []

        timestamps = [
            "2026-12-02T10:00:00",
            "2026-12-02T10:01:00",
            "2026-12-02T10:02:00"
        ]

        for timestamp in timestamps:
            events.append({
                "timestamp": datetime.strptime(
                    timestamp, "%Y-%m-%dT%H:%M:%S"
                ),
                "status": "Failed",
                "username": "admin",
                "ip_address": "203.0.113.10"
            })

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failed_attempts"], 3)

    def test_successful_login_after_failures(self):
        events = []

        timestamps = [
            ("2026-12-02T10:00:00", "Failed"),
            ("2026-12-02T10:01:00", "Failed"),
            ("2026-12-02T10:02:00", "Failed"),
            ("2026-12-02T10:03:00", "Accepted")
        ]

        for timestamp, status in timestamps:
            events.append({
                "timestamp": datetime.strptime(
                    timestamp, "%Y-%m-%dT%H:%M:%S"
                ),
                "status": status,
                "username": "admin",
                "ip_address": "203.0.113.10"
            })

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertTrue(
            alerts[0]["successful_after_failures"]
        )

    def test_failures_outside_time_window(self):
        events = []

        timestamps = [
            "2026-12-02T10:00:00",
            "2026-12-02T10:01:00",
            "2026-12-02T10:10:00"
        ]

        for timestamp in timestamps:
            events.append({
                "timestamp": datetime.strptime(
                    timestamp, "%Y-%m-%dT%H:%M:%S"
                ),
                "status": "Failed",
                "username": "admin",
                "ip_address": "203.0.113.10"
            })

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()

