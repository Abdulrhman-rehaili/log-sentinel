# log-sentinel report

**Source:** `samples/auth.log`  
**Total alerts: 8 (critical=1, high=3, medium=4)**

## Top offending IPs

| IP | Alerts |
|---|---|
| `185.220.101.47` | 3 |
| `45.155.205.233` | 1 |

## Alerts

| Time | Severity | MITRE | Rule | Summary |
|---|---|---|---|---|
| 2026-12-05 09:31:10 | **critical** | [T1110 / T1078](https://attack.mitre.org/techniques/T1110/) | `ssh_success_after_bruteforce` | Successful login as 'root' from 185.220.101.47 after 14 failed attempts - possible compromise |
| 2026-12-05 09:10:29 | **high** | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | `ssh_password_spray` | 45.155.205.233 tried 5 different accounts within 300s |
| 2026-12-05 09:30:36 | **high** | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | `ssh_brute_force` | 10 failed SSH logins from 185.220.101.47 within 300s |
| 2026-12-05 09:32:15 | **high** | [T1098](https://attack.mitre.org/techniques/T1098/) | `privileged_group_add` | 'sysupdate' added to privileged group 'sudo' |
| 2026-12-05 09:31:10 | **medium** | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) | `ssh_root_login` | Direct root SSH login from 185.220.101.47 |
| 2026-12-05 09:32:11 | **medium** | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | `local_account_created` | New local account 'sysupdate' (UID 1005) |
| 2026-12-05 11:05:09 | **medium** | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | `sudo_auth_failures` | carol failed sudo authentication 3 time(s) |
| 2026-12-05 11:25:00 | **medium** | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | `sudo_root_shell` | alice opened an interactive root shell via sudo |

