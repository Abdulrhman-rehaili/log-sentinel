"""Stateful detections over a time-ordered stream of auth events.

Each detection is mapped to a MITRE ATT&CK technique so alerts can be
triaged and reported the same way a SOC would in a SIEM.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from typing import Iterable, List

from .parser import Event

SHELLS = ("/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/bash", "/usr/bin/sh",
          "/bin/dash", "/usr/bin/zsh")
SENSITIVE_GROUPS = {"sudo", "wheel", "admin", "root", "docker", "adm"}


@dataclass
class Config:
    window_seconds: int = 300           # sliding window for rate-based rules
    brute_force_threshold: int = 10     # failures from one IP in window
    spray_user_threshold: int = 5       # distinct users from one IP in window
    compromise_min_failures: int = 5    # failures before a success => suspicious


@dataclass
class Alert:
    rule: str
    severity: str
    mitre: str
    timestamp: datetime
    host: str
    summary: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d


class Detector:
    def __init__(self, config: Config | None = None):
        self.cfg = config or Config()
        self.window = timedelta(seconds=self.cfg.window_seconds)
        self.fail_times: dict[str, deque] = defaultdict(deque)       # ip -> [(ts, user)]
        self.total_failures: dict[str, int] = defaultdict(int)        # ip -> lifetime count
        self.bf_alerted: set[str] = set()
        self.spray_alerted: set[str] = set()
        self.alerts: List[Alert] = []

    # -- helpers -----------------------------------------------------------
    def _emit(self, **kw) -> None:
        self.alerts.append(Alert(**kw))

    def _slide(self, ip: str, now: datetime) -> deque:
        q = self.fail_times[ip]
        while q and now - q[0][0] > self.window:
            q.popleft()
        if not q:  # window fully expired -> allow a new alert for this IP
            self.bf_alerted.discard(ip)
            self.spray_alerted.discard(ip)
        return q

    # -- main entry --------------------------------------------------------
    def process(self, ev: Event) -> None:
        handler = getattr(self, f"_on_{ev.kind}", None)
        if handler:
            handler(ev)

    def run(self, events: Iterable[Event]) -> List[Alert]:
        for ev in sorted(events, key=lambda e: e.timestamp):
            self.process(ev)
        return self.alerts

    # -- handlers ----------------------------------------------------------
    def _on_ssh_failed(self, ev: Event) -> None:
        ip, now = ev.ip, ev.timestamp
        q = self._slide(ip, now)
        q.append((now, ev.user))
        self.total_failures[ip] += 1

        if len(q) >= self.cfg.brute_force_threshold and ip not in self.bf_alerted:
            self.bf_alerted.add(ip)
            self._emit(rule="ssh_brute_force", severity="high", mitre="T1110.001",
                       timestamp=now, host=ev.host,
                       summary=f"{len(q)} failed SSH logins from {ip} within "
                               f"{self.cfg.window_seconds}s",
                       evidence={"src_ip": ip, "failures": len(q),
                                 "first_seen": q[0][0].isoformat()})

        users = {u for _, u in q}
        if len(users) >= self.cfg.spray_user_threshold and ip not in self.spray_alerted:
            self.spray_alerted.add(ip)
            self._emit(rule="ssh_password_spray", severity="high", mitre="T1110.003",
                       timestamp=now, host=ev.host,
                       summary=f"{ip} tried {len(users)} different accounts within "
                               f"{self.cfg.window_seconds}s",
                       evidence={"src_ip": ip, "users": sorted(users)})

    # 'Invalid user' lines precede the matching 'Failed password' line, so
    # they are not counted again (avoids double counting).
    def _on_ssh_invalid_user(self, ev: Event) -> None:
        return None

    def _on_ssh_accepted(self, ev: Event) -> None:
        ip, user = ev.ip, ev.user
        prior = self.total_failures.get(ip, 0)
        if prior >= self.cfg.compromise_min_failures:
            self._emit(rule="ssh_success_after_bruteforce", severity="critical",
                       mitre="T1110 / T1078", timestamp=ev.timestamp, host=ev.host,
                       summary=f"Successful login as '{user}' from {ip} after "
                               f"{prior} failed attempts - possible compromise",
                       evidence={"src_ip": ip, "user": user, "prior_failures": prior,
                                 "method": ev.fields.get("method")})
        if user == "root":
            self._emit(rule="ssh_root_login", severity="medium", mitre="T1078.003",
                       timestamp=ev.timestamp, host=ev.host,
                       summary=f"Direct root SSH login from {ip}",
                       evidence={"src_ip": ip, "method": ev.fields.get("method")})

    def _on_sudo_command(self, ev: Event) -> None:
        cmd = ev.fields.get("command", "")
        fails = int(ev.fields.get("fails", 0) or 0)
        if fails:
            self._emit(rule="sudo_auth_failures", severity="medium", mitre="T1548.003",
                       timestamp=ev.timestamp, host=ev.host,
                       summary=f"{ev.user} failed sudo authentication {fails} time(s)",
                       evidence={"user": ev.user, "command": cmd})
            return
        binary = cmd.split()[0] if cmd else ""
        if binary in SHELLS or "-i" in cmd.split() or binary.endswith("/su"):
            self._emit(rule="sudo_root_shell", severity="medium", mitre="T1548.003",
                       timestamp=ev.timestamp, host=ev.host,
                       summary=f"{ev.user} opened an interactive root shell via sudo",
                       evidence={"user": ev.user, "command": cmd,
                                 "target": ev.fields.get("target")})

    def _on_sudo_auth_failure(self, ev: Event) -> None:
        return None  # covered by the sudo_command summary line

    def _on_user_created(self, ev: Event) -> None:
        self._emit(rule="local_account_created", severity="medium", mitre="T1136.001",
                   timestamp=ev.timestamp, host=ev.host,
                   summary=f"New local account '{ev.user}' (UID {ev.fields.get('uid')})",
                   evidence=dict(ev.fields))

    def _on_group_member_added(self, ev: Event) -> None:
        group = ev.fields.get("group", "")
        if group in SENSITIVE_GROUPS:
            self._emit(rule="privileged_group_add", severity="high", mitre="T1098",
                       timestamp=ev.timestamp, host=ev.host,
                       summary=f"'{ev.user}' added to privileged group '{group}'",
                       evidence=dict(ev.fields))
