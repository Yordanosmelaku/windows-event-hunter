# Windows Event Hunter

Finds common attacker activity in exported Windows events and maps it to MITRE ATT&CK.

Python 3 only, no extra packages.

## What it finds

- Brute force, password spraying, and a successful logon right after
- Encoded PowerShell, LSASS dumping and deleted backups
- Office programs that start a shell
- New services, scheduled tasks, users and administrators
- Cleared security logs

## Usage

```bash
python3 windows_event_hunter.py samples/events.jsonl
```

Output with the included sample data:

```
2026-12-28T10:01:20+03:00  [HIGH] SRV1  T1110.003  password spraying from 203.0.113.5: 5 users tried
2026-12-28T10:02:00+03:00  [CRITICAL] SRV1  T1078  backup logged on from 203.0.113.5 right after the attack
2026-12-28T10:05:00+03:00  [MEDIUM] SRV1  T1136  user account created: support2
2026-12-28T10:05:30+03:00  [HIGH] SRV1  T1098  support2 added to Administrators
2026-12-28T10:09:00+03:00  [CRITICAL] SRV1  T1490  deletes backups or shadow copies: vssadmin delete shadows /all /quiet
2026-12-28T10:10:00+03:00  [HIGH] SRV1  T1070.001  security log was cleared
6 alert(s)
```

Run the tests with `python3 -m unittest`.

## Good to know

- Input is JSON lines with `time`, `event_id` and the event fields.
- Event 4688 needs command line logging turned on in Windows.
- Administrators also create services and tasks, so check medium alerts against planned changes.

MITRE ATT&CK: T1110, T1059.001, T1003.001, T1490, T1070.001
