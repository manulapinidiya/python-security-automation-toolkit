import unittest
from datetime import datetime
from modules.ssh_analyzer import parse_failed_logs, detect_brute_force


# Unit tests for SSH log parsing and brute-force detection.
class TestSSHAnalyzer(unittest.TestCase):

    # Verify that a valid failed login is counted and grouped by IP.
    def test_valid_failed_login(self):
        logs = [
            "Dec 21 10:15:01 server sshd[1234]: Failed password for root from 192.168.56.20 port 54321 ssh2"
        ]

        failed_ips, valid, invalid, skipped = parse_failed_logs(
            logs, 2026
        )

        self.assertEqual(valid, 1)
        self.assertEqual(invalid, 0)
        self.assertEqual(skipped, 0)
        self.assertIn("192.168.56.20", failed_ips)

    # Reject invalid source IP addresses.
    def test_invalid_ip(self):
        logs = [
            "Dec 21 10:15:01 server sshd[1234]: Failed password for root from 999.999.999.999 port 54321 ssh2"
        ]

        failed_ips, valid, invalid, skipped = parse_failed_logs(
            logs, 2026
        )

        self.assertEqual(valid, 0)
        self.assertEqual(invalid, 1)
        self.assertEqual(skipped, 0)
        self.assertEqual(failed_ips, {})

    # Reject malformed timestamps without crashing.
    def test_invalid_timestamp(self):
        logs = [
            "Dec 21 99:15:01 server sshd[1234]: Failed password for root from 192.168.56.20 port 54321 ssh2"
        ]

        failed_ips, valid, invalid, skipped = parse_failed_logs(
            logs, 2026
        )

        self.assertEqual(valid, 0)
        self.assertEqual(invalid, 1)
        self.assertEqual(skipped, 0)
        self.assertEqual(failed_ips, {})

    # Ensure successful logins are skipped.
    def test_successful_login(self):
        logs = [
            "Dec 21 10:15:01 server sshd[1234]: Accepted password for root from 192.168.56.20 port 54321 ssh2"
        ]

        failed_ips, valid, invalid, skipped = parse_failed_logs(
            logs, 2026
        )

        self.assertEqual(valid, 0)
        self.assertEqual(invalid, 0)
        self.assertEqual(skipped, 1)
        self.assertEqual(failed_ips, {})

    # Group equivalent IPv6 representations under one key.
    def test_ipv6_normalization(self):
        logs = [
            "Dec 21 10:15:01 server sshd[1234]: Failed password for root from 2001:0db8:0:0:0:0:0:1 port 54321 ssh2",
            "Dec 21 10:15:26 server sshd[1235]: Failed password for root from 2001:db8::1 port 54322 ssh2"
        ]

        failed_ips, valid, invalid, skipped = parse_failed_logs(
            logs, 2026
        )

        self.assertEqual(valid, 2)
        self.assertEqual(invalid, 0)
        self.assertEqual(skipped, 0)
        self.assertEqual(len(failed_ips), 1)
        self.assertEqual(len(failed_ips["2001:db8::1"]), 2)

    # Detect three failed attempts within the configured window.
    def test_brute_force_detection(self):
        failed_ips = {
            "192.168.56.20": [
                datetime(2026, 12, 21, 10, 15, 1),
                datetime(2026, 12, 21, 10, 15, 20),
                datetime(2026, 12, 21, 10, 15, 35)
            ]
        }

        alerts = detect_brute_force(
            failed_ips, threshold=3, time_window=60
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["source_ip"], "192.168.56.20")
        self.assertEqual(alerts[0]["failed_attempts"], 3)
        self.assertEqual(alerts[0]["time_difference"], 34.0)

    # Ensure widely spaced attempts do not trigger an alert.
    def test_attempts_outside_window(self):
        failed_ips = {
            "192.168.56.20": [
                datetime(2026, 12, 21, 10, 15, 0),
                datetime(2026, 12, 21, 10, 17, 0),
                datetime(2026, 12, 21, 10, 19, 0)
            ]
        }

        alerts = detect_brute_force(
            failed_ips, threshold=3, time_window=60
        )

        self.assertEqual(len(alerts), 0)

    # Include attempts spanning exactly the time-window limit.
    def test_exact_time_window(self):
        failed_ips = {
            "192.168.56.20": [
                datetime(2026, 12, 21, 10, 15, 0),
                datetime(2026, 12, 21, 10, 15, 30),
                datetime(2026, 12, 21, 10, 16, 0)
            ]
        }

        alerts = detect_brute_force(
            failed_ips, threshold=3, time_window=60
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failed_attempts"], 3)
        self.assertEqual(alerts[0]["time_difference"], 60)

    # Ensure detection continues after the first suspicious IP.
    def test_multiple_suspicious_ips(self):
        failed_ips = {
            "192.168.56.20": [
                datetime(2026, 12, 21, 10, 15, 0),
                datetime(2026, 12, 21, 10, 15, 20),
                datetime(2026, 12, 21, 10, 15, 40)
            ],
            "192.168.56.30": [
                datetime(2026, 12, 21, 10, 20, 0),
                datetime(2026, 12, 21, 10, 20, 10),
                datetime(2026, 12, 21, 10, 20, 25)
            ]
        }

        alerts = detect_brute_force(
            failed_ips, threshold=3, time_window=60
        )

        self.assertEqual(len(alerts), 2)

        source_ips = [alert["source_ip"] for alert in alerts]

        self.assertIn("192.168.56.20", source_ips)
        self.assertIn("192.168.56.30", source_ips)

    # Handle empty input without generating alerts.
    def test_empty_logs(self):
        logs = []

        failed_ips, valid, invalid, skipped = parse_failed_logs(
            logs, 2026
        )

        alerts = detect_brute_force(failed_ips)

        self.assertEqual(failed_ips, {})
        self.assertEqual(valid, 0)
        self.assertEqual(invalid, 0)
        self.assertEqual(skipped, 0)
        self.assertEqual(len(alerts), 0)

    # Reject invalid threshold and time-window values.
    def test_invalid_parameters(self):
        with self.assertRaises(ValueError):
            detect_brute_force({}, threshold=0)

        with self.assertRaises(ValueError):
            detect_brute_force({}, time_window=-60)

    # Detect a qualifying burst after earlier non-qualifying windows.
    def test_late_brute_force_detection(self):
        failed_ips = {
            "192.168.56.20": [
                datetime(2026, 12, 21, 10, 10, 0),
                datetime(2026, 12, 21, 10, 12, 0),
                datetime(2026, 12, 21, 10, 15, 0),
                datetime(2026, 12, 21, 10, 15, 20),
                datetime(2026, 12, 21, 10, 15, 40)
            ]
        }

        alerts = detect_brute_force(failed_ips)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failed_attempts"], 3)
        self.assertEqual(alerts[0]["time_difference"], 40.0)
        self.assertEqual(alerts[0]["first_attempt"], datetime(2026, 12, 21, 10, 15, 0))
        self.assertEqual(alerts[0]["last_attempt"], datetime(2026, 12, 21, 10, 15, 40))

    # Detect out-of-order attempts without modifying the input.
    def test_unsorted_timestamps(self):
        failed_ips = {
            "192.168.56.20": [
                datetime(2026, 12, 21, 10, 15, 40),
                datetime(2026, 12, 21, 10, 15, 0),
                datetime(2026, 12, 21, 10, 15, 20)
            ]
        }

        # Save a copy before detection
        original_timestamps = failed_ips["192.168.56.20"].copy()

        alerts = detect_brute_force(failed_ips)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["time_difference"], 40.0)
        self.assertEqual(alerts[0]["first_attempt"], datetime(2026, 12, 21, 10, 15, 0))
        self.assertEqual(alerts[0]["last_attempt"], datetime(2026, 12, 21, 10, 15, 40))

        # Verify original timestamps remain unchanged
        self.assertEqual(failed_ips["192.168.56.20"], original_timestamps)

    # Count failed logins with missing source IPs as invalid.
    def test_missing_ip(self):
        logs = [
            "Dec 21 10:15:01 server sshd[1234]: Failed password for root"
        ]

        failed_ips, valid, invalid, skipped = parse_failed_logs(
            logs, 2026
        )

        self.assertEqual(valid, 0)
        self.assertEqual(invalid, 1)
        self.assertEqual(skipped, 0)
        self.assertEqual(failed_ips, {})

    # Require the minimum number of attempts even within the window.
    def test_insufficient_attempts(self):
        failed_ips = {
            "192.168.56.20": [
                datetime(2026, 12, 21, 10, 15, 0),
                datetime(2026, 12, 21, 10, 15, 5)
            ]
        }

        alerts = detect_brute_force(
            failed_ips, threshold=3, time_window=60
        )

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()