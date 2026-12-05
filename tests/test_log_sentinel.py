import json
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from log_sentinel.detectors import Config, Detector
from log_sentinel.parser import parse_line, parse_lines
from log_sentinel import cli

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "auth.log"


def line(t, msg, proc="sshd[1]"):
    return f"{t:%b} {t.day:>2} {t:%H:%M:%S} web01 {proc}: {msg}"


class ParserTests(unittest.TestCase):
    def test_failed_invalid_user(self):
        ev = parse_line("Dec  5 09:10:01 web01 sshd[2000]: Failed password for invalid user "
                        "admin from 45.155.205.233 port 40000 ssh2", 2026)
        self.assertEqual(ev.kind, "ssh_failed")
        self.assertEqual(ev.user, "admin")
        self.assertEqual(ev.ip, "45.155.205.233")
        self.assertEqual(ev.timestamp, datetime(2026, 12, 5, 9, 10, 1))

    def test_iso_timestamp(self):
        ev = parse_line("2026-12-05T10:00:00.123+03:00 web01 sshd[9]: Accepted publickey "
                        "for alice from 10.0.0.5 port 2222 ssh2")
        self.assertEqual(ev.kind, "ssh_accepted")
        self.assertEqual(ev.timestamp.hour, 10)

    def test_irrelevant_line_ignored(self):
        self.assertIsNone(parse_line("Dec  5 09:10:01 web01 CRON[1]: session opened", 2026))
        self.assertIsNone(parse_line("garbage"))


class DetectorTests(unittest.TestCase):
    t0 = datetime(2026, 12, 5, 9, 0, 0)

    def run_lines(self, lines, **cfg):
        return Detector(Config(**cfg)).run(parse_lines(lines, 2026))

    def test_brute_force_fires_once(self):
        lines = [line(self.t0 + timedelta(seconds=i),
                      f"Failed password for root from 1.2.3.4 port {i} ssh2") for i in range(25)]
        rules = [a.rule for a in self.run_lines(lines)]
        self.assertEqual(rules.count("ssh_brute_force"), 1)

    def test_below_threshold_no_alert(self):
        lines = [line(self.t0 + timedelta(seconds=i),
                      f"Failed password for root from 1.2.3.4 port {i} ssh2") for i in range(9)]
        self.assertEqual(self.run_lines(lines), [])

    def test_failures_outside_window_not_aggregated(self):
        lines = [line(self.t0 + timedelta(minutes=i * 10),
                      f"Failed password for root from 1.2.3.4 port {i} ssh2") for i in range(20)]
        self.assertNotIn("ssh_brute_force", [a.rule for a in self.run_lines(lines)])

    def test_password_spray(self):
        lines = [line(self.t0 + timedelta(seconds=i),
                      f"Failed password for invalid user u{i} from 5.6.7.8 port {i} ssh2")
                 for i in range(6)]
        self.assertIn("ssh_password_spray", [a.rule for a in self.run_lines(lines)])

    def test_success_after_bruteforce_is_critical(self):
        lines = [line(self.t0 + timedelta(seconds=i),
                      f"Failed password for bob from 9.9.9.9 port {i} ssh2") for i in range(6)]
        lines.append(line(self.t0 + timedelta(seconds=30),
                          "Accepted password for bob from 9.9.9.9 port 7 ssh2"))
        crit = [a for a in self.run_lines(lines) if a.severity == "critical"]
        self.assertEqual(len(crit), 1)
        self.assertEqual(crit[0].evidence["prior_failures"], 6)

    def test_sudo_shell(self):
        lines = [line(self.t0, "   eve : TTY=pts/0 ; PWD=/home/eve ; USER=root ; COMMAND=/bin/bash",
                      proc="sudo")]
        self.assertEqual([a.rule for a in self.run_lines(lines)], ["sudo_root_shell"])

    def test_benign_sudo_no_alert(self):
        lines = [line(self.t0, "   eve : TTY=pts/0 ; PWD=/home/eve ; USER=root ; "
                               "COMMAND=/usr/bin/systemctl restart nginx", proc="sudo")]
        self.assertEqual(self.run_lines(lines), [])


class SampleScenarioTests(unittest.TestCase):
    def test_sample_end_to_end(self):
        with SAMPLE.open() as fh:
            alerts = Detector().run(parse_lines(fh, 2026))
        rules = sorted(a.rule for a in alerts)
        self.assertEqual(rules, sorted([
            "ssh_password_spray", "ssh_brute_force", "ssh_success_after_bruteforce",
            "ssh_root_login", "local_account_created", "privileged_group_add",
            "sudo_auth_failures", "sudo_root_shell"]))

    def test_cli_json_and_exit_code(self):
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main([str(SAMPLE), "--year", "2026", "-f", "json"])
        self.assertEqual(rc, 2)
        rows = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]
        self.assertTrue(all("mitre" in r for r in rows))


if __name__ == "__main__":
    unittest.main()
