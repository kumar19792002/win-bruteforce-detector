import unittest
from datetime import datetime, timedelta
from pathlib import Path

from detector.core import (LogonEvent, detect_bruteforce, detect_spraying,
                           detect_success_after_failures, load_events, run_all)

T0 = datetime(2026, 12, 1, 10, 0, 0)


def fail(sec, user="admin", ip="10.0.0.5"):
    return LogonEvent(T0 + timedelta(seconds=sec), 4625, user, ip, "3", "", "0xC000006A")


def ok(sec, user="admin", ip="10.0.0.5"):
    return LogonEvent(T0 + timedelta(seconds=sec), 4624, user, ip, "3")


class BruteForceTests(unittest.TestCase):
    def test_flags_burst(self):
        alerts = detect_bruteforce([fail(i * 10) for i in range(6)])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].count, 6)

    def test_ignores_slow_failures(self):
        # 6 failures spread over an hour should not trigger a 5-minute rule.
        self.assertEqual(detect_bruteforce([fail(i * 600) for i in range(6)]), [])

    def test_below_threshold(self):
        self.assertEqual(detect_bruteforce([fail(i) for i in range(4)]), [])


class SprayingTests(unittest.TestCase):
    def test_many_accounts_one_ip(self):
        events = [fail(i * 20, user=f"user{i}") for i in range(6)]
        alerts = detect_spraying(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(len(alerts[0].users), 6)

    def test_different_ips_not_spraying(self):
        events = [fail(i * 20, user=f"user{i}", ip=f"10.0.0.{i}") for i in range(6)]
        self.assertEqual(detect_spraying(events), [])


class SuccessAfterFailureTests(unittest.TestCase):
    def test_success_after_failures_is_critical(self):
        events = [fail(i * 5) for i in range(6)] + [ok(40)]
        alerts = detect_success_after_failures(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "Critical")

    def test_normal_typo_then_success_is_fine(self):
        self.assertEqual(detect_success_after_failures([fail(0), ok(20)]), [])


class SampleFileTests(unittest.TestCase):
    def test_sample_has_all_three_scenarios(self):
        sample = Path(__file__).resolve().parents[1] / "samples" / "security_logons_sample.csv"
        rules = {a.rule for a in run_all(load_events(sample))}
        self.assertIn("Brute-force password guessing", rules)
        self.assertIn("Password spraying", rules)
        self.assertIn("Successful logon after repeated failures", rules)


if __name__ == "__main__":
    unittest.main()
