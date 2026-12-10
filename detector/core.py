"""Core logic: load Windows logon events and detect brute-force style attacks.

Event IDs used:
    4625  An account failed to log on
    4624  An account was successfully logged on
"""
from __future__ import annotations

import csv
import json
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

# Windows "SubStatus" codes on 4625 events, translated into plain English.
FAILURE_REASONS = {
    "0xc0000064": "User name does not exist",
    "0xc000006a": "Wrong password",
    "0xc0000234": "Account locked out",
    "0xc0000072": "Account disabled",
    "0xc000006f": "Logon outside allowed hours",
    "0xc0000070": "Workstation not allowed",
    "0xc0000071": "Password expired",
    "0xc0000193": "Account expired",
    "0xc0000224": "Password must change at next logon",
}

LOGON_TYPES = {
    "2": "Interactive (keyboard)",
    "3": "Network (e.g. SMB)",
    "4": "Batch",
    "5": "Service",
    "7": "Unlock",
    "8": "Network cleartext",
    "10": "Remote Desktop",
    "11": "Cached interactive",
}

# Field names accepted from different exports (PowerShell, Splunk, Sysmon-style JSON).
FIELD_ALIASES = {
    "time": ["TimeCreated", "time", "_time", "Timestamp", "TimeGenerated"],
    "event_id": ["EventId", "EventID", "event_id", "Id"],
    "user": ["TargetUserName", "user", "Account_Name", "TargetUser"],
    "ip": ["IpAddress", "src_ip", "Source_Network_Address", "ip"],
    "logon_type": ["LogonType", "Logon_Type", "logon_type"],
    "workstation": ["WorkstationName", "Workstation_Name", "src_host", "workstation"],
    "substatus": ["SubStatus", "Sub_Status", "substatus", "Status"],
}

TIME_FORMATS = [
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
    "%m/%d/%Y %H:%M:%S",
]


@dataclass
class LogonEvent:
    time: datetime
    event_id: int
    user: str
    ip: str
    logon_type: str = ""
    workstation: str = ""
    substatus: str = ""

    @property
    def failed(self) -> bool:
        return self.event_id == 4625

    @property
    def reason(self) -> str:
        return FAILURE_REASONS.get(self.substatus.lower(), self.substatus or "")


@dataclass
class Alert:
    rule: str
    severity: str
    mitre: str
    source_ip: str
    users: list[str]
    count: int
    first_seen: datetime
    last_seen: datetime
    details: str
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["first_seen"] = self.first_seen.isoformat()
        d["last_seen"] = self.last_seen.isoformat()
        return d


def _pick(row: dict, key: str) -> str:
    for name in FIELD_ALIASES[key]:
        if name in row and row[name] not in (None, ""):
            return str(row[name]).strip()
    return ""


def parse_time(value: str) -> datetime:
    value = value.strip().replace("Z", "+00:00")
    for fmt in TIME_FORMATS:
        try:
            dt = datetime.strptime(value, fmt)
            return dt.replace(tzinfo=None)  # compare everything as naive local/UTC time
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(value).replace(tzinfo=None)
    except ValueError as exc:
        raise ValueError(f"Unrecognised time format: {value!r}") from exc


def _row_to_event(row: dict) -> LogonEvent | None:
    try:
        event_id = int(_pick(row, "event_id"))
    except ValueError:
        return None
    if event_id not in (4624, 4625):
        return None
    ip = _pick(row, "ip")
    if ip in ("", "-", "::1", "127.0.0.1"):
        ip = "local"
    return LogonEvent(
        time=parse_time(_pick(row, "time")),
        event_id=event_id,
        user=_pick(row, "user").lower() or "(blank)",
        ip=ip,
        logon_type=_pick(row, "logon_type"),
        workstation=_pick(row, "workstation"),
        substatus=_pick(row, "substatus"),
    )


def load_events(path: str | Path) -> list[LogonEvent]:
    """Load a CSV or JSON-lines export. Returns events sorted by time."""
    path = Path(path)
    rows: Iterable[dict]
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() in (".json", ".jsonl", ".ndjson"):
        stripped = text.lstrip()
        if stripped.startswith("["):
            rows = json.loads(text)
        else:
            rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    else:
        rows = csv.DictReader(text.splitlines())
    events = [e for e in (_row_to_event(r) for r in rows) if e is not None]
    events.sort(key=lambda e: e.time)
    return events


def _fmt(e: LogonEvent) -> str:
    kind = "FAIL" if e.failed else "SUCCESS"
    extra = f" ({e.reason})" if e.failed and e.reason else ""
    return f"{e.time:%Y-%m-%d %H:%M:%S} {kind} user={e.user} ip={e.ip}{extra}"


def detect_bruteforce(events: list[LogonEvent], threshold: int = 5,
                      window: timedelta = timedelta(minutes=5)) -> list[Alert]:
    """Many failed logons for ONE account from ONE source in a short window (T1110.001)."""
    groups: dict[tuple[str, str], list[LogonEvent]] = defaultdict(list)
    for e in events:
        if e.failed:
            groups[(e.ip, e.user)].append(e)

    alerts = []
    for (ip, user), fails in groups.items():
        start = 0
        best: tuple[int, int] | None = None
        for end in range(len(fails)):
            while fails[end].time - fails[start].time > window:
                start += 1
            size = end - start + 1
            if size >= threshold and (best is None or size > best[1] - best[0] + 1):
                best = (start, end)
        if best:
            burst = fails[best[0]: best[1] + 1]
            alerts.append(Alert(
                rule="Brute-force password guessing",
                severity="High" if len(burst) >= threshold * 2 else "Medium",
                mitre="T1110.001 Brute Force: Password Guessing",
                source_ip=ip, users=[user], count=len(burst),
                first_seen=burst[0].time, last_seen=burst[-1].time,
                details=f"{len(burst)} failed logons for '{user}' from {ip} within "
                        f"{int(window.total_seconds() // 60)} min.",
                evidence=[_fmt(e) for e in burst[:5]],
            ))
    return alerts


def detect_spraying(events: list[LogonEvent], min_users: int = 5,
                    window: timedelta = timedelta(minutes=10)) -> list[Alert]:
    """ONE source failing against MANY different accounts in a short window (T1110.003)."""
    by_ip: dict[str, list[LogonEvent]] = defaultdict(list)
    for e in events:
        if e.failed:
            by_ip[e.ip].append(e)

    alerts = []
    for ip, fails in by_ip.items():
        start = 0
        best_users: set[str] = set()
        best_slice = (0, -1)
        for end in range(len(fails)):
            while fails[end].time - fails[start].time > window:
                start += 1
            users = {e.user for e in fails[start: end + 1]}
            if len(users) > len(best_users):
                best_users, best_slice = users, (start, end)
        if len(best_users) >= min_users:
            burst = fails[best_slice[0]: best_slice[1] + 1]
            alerts.append(Alert(
                rule="Password spraying",
                severity="High",
                mitre="T1110.003 Brute Force: Password Spraying",
                source_ip=ip, users=sorted(best_users), count=len(burst),
                first_seen=burst[0].time, last_seen=burst[-1].time,
                details=f"{ip} failed against {len(best_users)} different accounts within "
                        f"{int(window.total_seconds() // 60)} min.",
                evidence=[_fmt(e) for e in burst[:5]],
            ))
    return alerts


def detect_success_after_failures(events: list[LogonEvent], threshold: int = 5,
                                  window: timedelta = timedelta(minutes=10)) -> list[Alert]:
    """A successful logon right after many failures for the same account and source:
    the guess may have worked (T1078 Valid Accounts)."""
    recent_fails: dict[tuple[str, str], list[LogonEvent]] = defaultdict(list)
    alerts = []
    for e in events:
        key = (e.ip, e.user)
        if e.failed:
            recent_fails[key].append(e)
            continue
        fails = [f for f in recent_fails.get(key, []) if e.time - f.time <= window]
        if len(fails) >= threshold:
            alerts.append(Alert(
                rule="Successful logon after repeated failures",
                severity="Critical",
                mitre="T1078 Valid Accounts (after T1110)",
                source_ip=e.ip, users=[e.user], count=len(fails),
                first_seen=fails[0].time, last_seen=e.time,
                details=f"'{e.user}' logged on successfully from {e.ip} after {len(fails)} "
                        f"failures. Check whether this account is compromised.",
                evidence=[_fmt(f) for f in fails[-3:]] + [_fmt(e)],
            ))
        recent_fails[key] = []
    return alerts


def run_all(events: list[LogonEvent], threshold: int = 5, spray_users: int = 5,
            window_minutes: int = 5) -> list[Alert]:
    window = timedelta(minutes=window_minutes)
    alerts = (
        detect_success_after_failures(events, threshold, window * 2)
        + detect_spraying(events, spray_users, window * 2)
        + detect_bruteforce(events, threshold, window)
    )
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    alerts.sort(key=lambda a: (order.get(a.severity, 9), a.first_seen))
    return alerts


def summary(events: list[LogonEvent]) -> dict:
    fails = [e for e in events if e.failed]
    top_ips: dict[str, int] = defaultdict(int)
    top_users: dict[str, int] = defaultdict(int)
    reasons: dict[str, int] = defaultdict(int)
    for e in fails:
        top_ips[e.ip] += 1
        top_users[e.user] += 1
        reasons[e.reason or "Unknown"] += 1

    def top(d: dict[str, int], n: int = 5):
        return sorted(d.items(), key=lambda kv: kv[1], reverse=True)[:n]

    return {
        "total_events": len(events),
        "failed": len(fails),
        "successful": len(events) - len(fails),
        "first": events[0].time.isoformat() if events else None,
        "last": events[-1].time.isoformat() if events else None,
        "top_failed_ips": top(top_ips),
        "top_failed_users": top(top_users),
        "failure_reasons": top(reasons, 10),
    }
