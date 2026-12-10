# Logon Activity Report

*Generated 2026-12-10 12:40 from `samples/security_logons_sample.csv`*

## Summary

- Events analyzed: **190** (49 failed, 141 successful)
- Time range: 2026-12-01T08:01:20 to 2026-12-01T16:58:04
- Alerts: **4**

### Top sources of failed logons

| Source IP | Failed logons |
|---|---|
| 192.168.56.101 | 18 |
| 192.168.56.102 | 11 |
| 192.168.56.103 | 9 |
| 192.168.56.13 | 4 |
| 192.168.56.11 | 3 |

### Why logons failed

| Reason | Count |
|---|---|
| Wrong password | 47 |
| User name does not exist | 2 |

## Alerts

### 1. Successful logon after repeated failures (Critical)

- **MITRE ATT&CK:** T1078 Valid Accounts (after T1110)
- **Source:** 192.168.56.103
- **Account(s):** svc_backup
- **When:** 2026-12-01 14:40:00 to 14:41:53
- **What happened:** 'svc_backup' logged on successfully from 192.168.56.103 after 9 failures. Check whether this account is compromised.

Evidence:
```
2026-12-01 14:41:12 FAIL user=svc_backup ip=192.168.56.103 (Wrong password)
2026-12-01 14:41:24 FAIL user=svc_backup ip=192.168.56.103 (Wrong password)
2026-12-01 14:41:36 FAIL user=svc_backup ip=192.168.56.103 (Wrong password)
2026-12-01 14:41:53 SUCCESS user=svc_backup ip=192.168.56.103
```

Recommended next steps:
1. Treat the account as possibly compromised: reset the password and end its sessions.
1. Check what the account did after the logon (process creation, new services, file access).
1. Block or isolate the source IP if it is not a known admin machine.

### 2. Brute-force password guessing (High)

- **MITRE ATT&CK:** T1110.001 Brute Force: Password Guessing
- **Source:** 192.168.56.101
- **Account(s):** administrator
- **When:** 2026-12-01 10:14:00 to 10:16:33
- **What happened:** 18 failed logons for 'administrator' from 192.168.56.101 within 5 min.

Evidence:
```
2026-12-01 10:14:00 FAIL user=administrator ip=192.168.56.101 (Wrong password)
2026-12-01 10:14:09 FAIL user=administrator ip=192.168.56.101 (Wrong password)
2026-12-01 10:14:18 FAIL user=administrator ip=192.168.56.101 (Wrong password)
2026-12-01 10:14:27 FAIL user=administrator ip=192.168.56.101 (Wrong password)
2026-12-01 10:14:36 FAIL user=administrator ip=192.168.56.101 (Wrong password)
```

Recommended next steps:
1. Block or rate-limit the source IP.
1. Confirm the account lockout threshold is set (for example 5 attempts).
1. If the account is a built-in admin, rename or disable it where possible.

### 3. Password spraying (High)

- **MITRE ATT&CK:** T1110.003 Brute Force: Password Spraying
- **Source:** 192.168.56.102
- **Account(s):** achen, admin, bkumar, dkim, guest, helpdesk, jsmith, mlopez, rpatel, svc_backup, test
- **When:** 2026-12-01 12:02:00 to 12:06:10
- **What happened:** 192.168.56.102 failed against 11 different accounts within 10 min.

Evidence:
```
2026-12-01 12:02:00 FAIL user=bkumar ip=192.168.56.102 (Wrong password)
2026-12-01 12:02:25 FAIL user=jsmith ip=192.168.56.102 (Wrong password)
2026-12-01 12:02:50 FAIL user=mlopez ip=192.168.56.102 (Wrong password)
2026-12-01 12:03:15 FAIL user=achen ip=192.168.56.102 (Wrong password)
2026-12-01 12:03:40 FAIL user=rpatel ip=192.168.56.102 (Wrong password)
```

Recommended next steps:
1. Block the source IP at the firewall.
1. Check whether any of the targeted accounts logged on successfully afterwards.
1. Confirm account lockout policy and MFA are enabled for these accounts.

### 4. Brute-force password guessing (Medium)

- **MITRE ATT&CK:** T1110.001 Brute Force: Password Guessing
- **Source:** 192.168.56.103
- **Account(s):** svc_backup
- **When:** 2026-12-01 14:40:00 to 14:41:36
- **What happened:** 9 failed logons for 'svc_backup' from 192.168.56.103 within 5 min.

Evidence:
```
2026-12-01 14:40:00 FAIL user=svc_backup ip=192.168.56.103 (Wrong password)
2026-12-01 14:40:12 FAIL user=svc_backup ip=192.168.56.103 (Wrong password)
2026-12-01 14:40:24 FAIL user=svc_backup ip=192.168.56.103 (Wrong password)
2026-12-01 14:40:36 FAIL user=svc_backup ip=192.168.56.103 (Wrong password)
2026-12-01 14:40:48 FAIL user=svc_backup ip=192.168.56.103 (Wrong password)
```

Recommended next steps:
1. Block or rate-limit the source IP.
1. Confirm the account lockout threshold is set (for example 5 attempts).
1. If the account is a built-in admin, rename or disable it where possible.
