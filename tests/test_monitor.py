import unittest
from datetime import datetime, timedelta

from monitor import detector, parser

BASE = datetime(2026, 11, 20, 8, 0, 0)


def make(ip, user, status, seconds):
    return {"time": BASE + timedelta(seconds=seconds), "ip": ip,
            "username": user, "status": status}


class ParserTests(unittest.TestCase):
    def test_simple_line(self):
        e = parser.parse_line("2026-11-20 08:01:10 1.2.3.4 admin FAILED")
        self.assertEqual(e["ip"], "1.2.3.4")
        self.assertEqual(e["status"], "FAILED")

    def test_linux_line(self):
        line = ("Nov 20 08:01:10 srv sshd[99]: Failed password for invalid user "
                "root from 5.6.7.8 port 22 ssh2")
        e = parser.parse_line(line)
        self.assertEqual(e["username"], "root")
        self.assertEqual(e["ip"], "5.6.7.8")
        self.assertEqual(e["status"], "FAILED")

    def test_bad_line_is_skipped(self):
        self.assertIsNone(parser.parse_line("this is not a log line"))
        events, bad = parser.parse_text("garbage\n\n2026-11-20 08:01:10 1.2.3.4 a SUCCESS")
        self.assertEqual((len(events), bad), (1, 1))


class DetectorTests(unittest.TestCase):
    def test_brute_force_detected(self):
        events = [make("9.9.9.9", "admin", "FAILED", i * 10) for i in range(6)]
        self.assertEqual(len(detector.brute_force(events)), 1)

    def test_slow_failures_not_detected(self):
        # 6 failures but one every 5 minutes: too slow to be brute force
        events = [make("9.9.9.9", "admin", "FAILED", i * 300) for i in range(6)]
        self.assertEqual(detector.brute_force(events), [])

    def test_normal_user_not_flagged(self):
        events = [make("1.1.1.1", "alice", "FAILED", 0),
                  make("1.1.1.1", "alice", "SUCCESS", 20)]
        self.assertEqual(detector.run_all(events), [])

    def test_password_spraying(self):
        users = ["a", "b", "c", "d", "e"]
        events = [make("8.8.8.8", u, "FAILED", i * 5) for i, u in enumerate(users)]
        alerts = detector.password_spraying(events)
        self.assertEqual(len(alerts), 1)

    def test_success_after_failures(self):
        events = [make("7.7.7.7", "admin", "FAILED", i * 5) for i in range(6)]
        events.append(make("7.7.7.7", "admin", "SUCCESS", 60))
        alerts = detector.success_after_failures(events)
        self.assertEqual(alerts[0]["severity"], "Critical")


if __name__ == "__main__":
    unittest.main()
