# 🛡️ log-sentinel

**Linux auth log threat detection for SOC analysts — SSH brute force, password spraying, account compromise and privilege escalation, mapped to MITRE ATT&CK.**

![CI](https://github.com/Abdulrhman-rehaili/log-sentinel/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

`log-sentinel` parses `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL) and runs **stateful, time-windowed detections** the same way a SIEM correlation rule does. It outputs a readable table, **JSON Lines for SIEM ingestion** (Splunk / Elastic / Wazuh), or a Markdown incident report.

## Detections

| Rule | Severity | MITRE ATT&CK | Logic |
|---|---|---|---|
| `ssh_brute_force` | high | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | ≥ N failed logins from one IP in a sliding window |
| `ssh_password_spray` | high | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | One IP failing against ≥ K **distinct** accounts in the window |
| `ssh_success_after_bruteforce` | **critical** | [T1110](https://attack.mitre.org/techniques/T1110/) → [T1078](https://attack.mitre.org/techniques/T1078/) | Successful login from an IP that previously failed ≥ M times |
| `ssh_root_login` | medium | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Local Accounts | Direct SSH login as `root` |
| `local_account_created` | medium | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Create Local Account | `useradd` new user event |
| `privileged_group_add` | high | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | User added to `sudo`/`wheel`/`docker`/`adm`… |
| `sudo_auth_failures` | medium | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Sudo | Repeated wrong sudo passwords |
| `sudo_root_shell` | medium | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Sudo | `sudo bash`, `sudo -i`, `sudo su` |

## Quick start

```bash
git clone https://github.com/Abdulrhman-rehaili/log-sentinel.git
cd log-sentinel
python3 -m log_sentinel samples/auth.log --year 2026
```

No dependencies — standard library only (Python 3.10+).

```
TIME                 SEVERITY  MITRE          RULE                           SUMMARY
--------------------------------------------------------------------------------------------------------------
2026-12-05 09:10:29  HIGH      T1110.003      ssh_password_spray             45.155.205.233 tried 5 different accounts within 300s
2026-12-05 09:30:36  HIGH      T1110.001      ssh_brute_force                10 failed SSH logins from 185.220.101.47 within 300s
2026-12-05 09:31:10  CRITICAL  T1110 / T1078  ssh_success_after_bruteforce   Successful login as 'root' from 185.220.101.47 after 14 failed attempts - possible compromise
2026-12-05 09:31:10  MEDIUM    T1078.003      ssh_root_login                 Direct root SSH login from 185.220.101.47
2026-12-05 09:32:11  MEDIUM    T1136.001      local_account_created          New local account 'sysupdate' (UID 1005)
2026-12-05 09:32:15  HIGH      T1098          privileged_group_add           'sysupdate' added to privileged group 'sudo'
2026-12-05 11:05:09  MEDIUM    T1548.003      sudo_auth_failures             carol failed sudo authentication 3 time(s)
2026-12-05 11:25:00  MEDIUM    T1548.003      sudo_root_shell                alice opened an interactive root shell via sudo

Total alerts: 8 (critical=1, high=3, medium=4)
```

The sample log tells a full attack story: a password spray → a brute force against `root` that **succeeds** → the attacker creates a backdoor account `sysupdate` and adds it to `sudo` (persistence) — plus an insider failing sudo on `/etc/shadow`. See the generated [`samples/report.md`](samples/report.md).

## Usage

```bash
# Real system logs (rotated .gz files are supported)
sudo python3 -m log_sentinel /var/log/auth.log /var/log/auth.log.2.gz

# JSON Lines for a SIEM / jq
python3 -m log_sentinel samples/auth.log -f json | jq 'select(.severity=="critical")'

# Markdown incident report
python3 -m log_sentinel samples/auth.log -f markdown -o report.md

# Tune thresholds and filter noise
python3 -m log_sentinel auth.log --window 600 --bf-threshold 20 --spray-threshold 8 --min-severity high

# Read from stdin (e.g. journald)
journalctl -u ssh --since today -o short | python3 -m log_sentinel -
```

**Exit codes:** `0` = nothing high/critical, `2` = high or critical alerts found → easy to wire into cron, CI or a SOAR playbook.

## How it works

```
auth.log ──► parser.py ──► Event stream ──► detectors.py ──► Alerts ──► report.py
             (regex per     (sorted by       (per-IP sliding          (table / JSONL /
              message type)  timestamp)        windows + state)         Markdown)
```

* **Sliding window:** each source IP has a `deque` of recent failures. Old entries are evicted when they fall outside `--window`. When the deque crosses the threshold an alert fires **once**, and re-arms only after the window empties — this is alert *suppression*, the same thing you configure in Splunk/Elastic rules to avoid alert fatigue.
* **Correlation:** `ssh_success_after_bruteforce` correlates two different event types (failure history + success) for the same IP — this is the single most important alert in the tool, because it turns "noise" into a likely compromise.
* **Double-count avoidance:** OpenSSH logs both `Invalid user X` and `Failed password for invalid user X` for one attempt; only the latter is counted.

## Investigation playbook (what to do with a critical alert)

1. **Contain:** block the source IP (`ufw deny from <ip>`), disable the account (`usermod -L <user>`).
2. **Scope:** `last -i`, `who`, `grep <ip> /var/log/auth.log*` — any other hosts touched?
3. **Persistence hunt:** new users (`/etc/passwd`), `~/.ssh/authorized_keys`, cron, systemd units.
4. **Enrich:** check the IP on AbuseIPDB / VirusTotal / GreyNoise.
5. **Harden:** `PasswordAuthentication no`, `PermitRootLogin no`, fail2ban, MFA.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- [ ] GeoIP / AbuseIPDB enrichment for source IPs
- [ ] Impossible-travel detection for successful logins
- [ ] Follow mode (`tail -f`) for real-time alerting
- [ ] Sigma rule export

## License

MIT — for educational and defensive use.
