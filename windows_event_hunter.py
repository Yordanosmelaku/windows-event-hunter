#!/usr/bin/env python3
"""Windows Event Hunter - find common attacker activity in exported Windows events.

Input: JSON lines with time (ISO 8601), event_id, computer and the event's own fields.
"""
import argparse
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta

COMMANDS = [
    ("T1059.001", "high", "encoded PowerShell command", r"powershell.*\s-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{20,}"),
    ("T1490", "critical", "deletes backups or shadow copies", r"vssadmin.*delete\s+shadows|wmic.*shadowcopy.*delete|bcdedit.*recoveryenabled\s+no"),
    ("T1105", "high", "downloads a file with a built-in tool", r"certutil.*-urlcache|bitsadmin.*/transfer"),
    ("T1003.001", "critical", "dumps LSASS memory (passwords)", r"procdump.*lsass|comsvcs\.dll.*minidump"),
    ("T1218.005", "high", "mshta runs remote code", r"mshta.*https?://"),
]
COMMANDS = [(t, s, text, re.compile(rx, re.I)) for t, s, text, rx in COMMANDS]
OFFICE = re.compile(r"(?:winword|excel|powerpnt|outlook)\.exe$", re.I)
SHELLS = re.compile(r"(?:cmd|powershell|pwsh|wscript|cscript|mshta)\.exe$", re.I)
SINGLE = {
    1102: ("T1070.001", "high", "security log was cleared"),
    4698: ("T1053.005", "medium", "scheduled task created"),
    4720: ("T1136", "medium", "user account created"),
    7045: ("T1543.003", "medium", "new service installed"),
}
ADMIN_GROUPS = {"administrators", "domain admins", "enterprise admins"}


def alert(e, technique, severity, text):
    return {"time": e["time"], "computer": e.get("computer", "?"), "technique": technique, "severity": severity, "text": text}


def single_events(e):
    event_id = int(e["event_id"])
    if event_id in SINGLE:
        technique, severity, text = SINGLE[event_id]
        extra = next((e[k] for k in ("TaskName", "ServiceName", "TargetUserName") if e.get(k)), "")
        yield alert(e, technique, severity, f"{text}{': ' + extra if extra else ''}")
    elif event_id in (4728, 4732, 4756) and e.get("TargetUserName", "").lower() in ADMIN_GROUPS:
        yield alert(e, "T1098", "high", f"{e.get('MemberName') or 'account'} added to {e['TargetUserName']}")
    elif event_id == 4688:
        command, parent, child = e.get("CommandLine", ""), e.get("ParentProcessName", ""), e.get("NewProcessName", "")
        for technique, severity, text, rx in COMMANDS:
            if rx.search(command):
                yield alert(e, technique, severity, f"{text}: {command[:100]}")
        if OFFICE.search(parent) and SHELLS.search(child):
            yield alert(e, "T1204.002", "high", f"Office started a shell: {parent} -> {child}")


def logon_attacks(events, failures=10, users=5, window=10):
    """Brute force, password spraying, and a success right after either one."""
    by_ip = defaultdict(list)
    for e in events:
        ip = e.get("IpAddress", "-")
        if int(e["event_id"]) in (4624, 4625) and ip not in ("-", "", "127.0.0.1", "::1"):
            by_ip[ip].append(e)
    span = timedelta(minutes=window)
    for ip, items in by_ip.items():
        recent, flagged, compromised = [], set(), set()
        for e in items:
            now, user = datetime.fromisoformat(e["time"]), e.get("TargetUserName", "?")
            recent = [(t, u) for t, u in recent if now - t <= span]
            if int(e["event_id"]) == 4625:
                recent.append((now, user))
                names = {u for _, u in recent}
                kind = "spray" if len(names) >= users else "brute" if len(recent) >= failures else None
                if kind and kind not in flagged:
                    flagged.add(kind)
                    yield (alert(e, "T1110.003", "high", f"password spraying from {ip}: {len(names)} users tried") if kind == "spray"
                           else alert(e, "T1110.001", "high", f"brute force from {ip}: {len(recent)} failed logons"))
            elif user not in compromised and (len(recent) >= failures or len({u for _, u in recent}) >= users):
                compromised.add(user)
                yield alert(e, "T1078", "critical", f"{user} logged on from {ip} right after the attack")


def hunt(events):
    events = sorted(events, key=lambda e: datetime.fromisoformat(e["time"]))
    out = [a for e in events for a in single_events(e)] + list(logon_attacks(events))
    return sorted(out, key=lambda a: datetime.fromisoformat(a["time"]))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("log")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    with open(a.log, encoding="utf-8-sig") as f:
        alerts = hunt([json.loads(line) for line in f if line.strip()])
    if a.json:
        print(json.dumps(alerts, indent=2))
        return
    for x in alerts:
        print(f"{x['time']}  [{x['severity'].upper()}] {x['computer']}  {x['technique']}  {x['text']}")
    print(f"{len(alerts)} alert(s)")


if __name__ == "__main__":
    main()
