"""Parse Linux auth.log (syslog format) lines into structured events."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Iterator, Optional

# "Dec  5 10:15:01 web01 sshd[1234]: message"
SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
# ISO-8601 timestamps used by newer rsyslog defaults:
# "2026-12-05T10:15:01.123456+03:00 web01 sshd[1234]: message"
ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)

MSG_PATTERNS = [
    ("ssh_failed", re.compile(
        r"Failed (?P<method>password|publickey|keyboard-interactive/pam) for "
        r"(?:invalid user )?(?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)")),
    ("ssh_invalid_user", re.compile(
        r"Invalid user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)(?: port (?P<port>\d+))?")),
    ("ssh_accepted", re.compile(
        r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for "
        r"(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)")),
    ("sudo_command", re.compile(
        r"^\s*(?P<user>\S+) : (?:(?P<fails>\d+) incorrect password attempts? ; )?"
        r"TTY=(?P<tty>\S+) ; PWD=(?P<pwd>\S+) ; USER=(?P<target>\S+) ; COMMAND=(?P<command>.+)$")),
    ("sudo_auth_failure", re.compile(
        r"pam_unix\(sudo:auth\): authentication failure;.*ruser=(?P<user>\S*)")),
    ("user_created", re.compile(r"new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")),
    ("group_member_added", re.compile(
        r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")),  # skip 'shadow group' dup
]


@dataclass
class Event:
    timestamp: datetime
    host: str
    process: str
    kind: str
    fields: dict = field(default_factory=dict)
    raw: str = ""

    @property
    def ip(self) -> Optional[str]:
        return self.fields.get("ip")

    @property
    def user(self) -> Optional[str]:
        return self.fields.get("user")


def _parse_timestamp(ts: str, year: int) -> datetime:
    if "T" in ts:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None)
    return datetime.strptime(f"{year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")


def parse_line(line: str, year: Optional[int] = None) -> Optional[Event]:
    """Return an Event for a security-relevant line, or None."""
    line = line.rstrip("\n")
    m = SYSLOG_RE.match(line) or ISO_RE.match(line)
    if not m:
        return None
    msg = m.group("msg")
    for kind, pattern in MSG_PATTERNS:
        mm = pattern.search(msg)
        if mm:
            fields = {k: v for k, v in mm.groupdict().items() if v is not None}
            ts = _parse_timestamp(m.group("ts"), year or datetime.now().year)
            return Event(ts, m.group("host"), m.group("proc"), kind, fields, line)
    return None


def parse_lines(lines: Iterable[str], year: Optional[int] = None) -> Iterator[Event]:
    for line in lines:
        ev = parse_line(line, year)
        if ev is not None:
            yield ev
