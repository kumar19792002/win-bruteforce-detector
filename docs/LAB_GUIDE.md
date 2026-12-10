# Lab Guide: Detecting Password Attacks on Windows

**Lab:** my SOC home lab (VirtualBox) · **Time:** about 1 hour · **Skills:** Windows Security logs, Event IDs 4624/4625, brute force vs. password spraying, Splunk, MITRE ATT&CK

## Goal

Attack my own Windows Server from Kali with wrong passwords, then catch it three ways: with this detector, with the Splunk searches in `splunk/`, and by reading the raw events. This is the most common alert a junior SOC analyst triages.

## Lab setup

All machines are on the VirtualBox **host-only network 192.168.56.0/24**.

| Machine | Role | IP |
|---|---|---|
| Kali Linux | Attacker | 192.168.56.101 |
| Windows Server 2025 | Target (RDP + SMB) | 192.168.56.102 |
| Ubuntu Server | Splunk | 192.168.56.10 |

```
 Kali .101  ──── wrong passwords (RDP / SMB) ────▶  WinServer .102
                                                     │ Security log (4625/4624)
                                                     ▼
                                    Splunk .10  ◀── Universal Forwarder
                                    detector     ◀── export_logons.ps1 (CSV)
```

> Lab rule: only attack machines I own, on the isolated host-only network.

## Step 1: Make sure Windows logs failed logons

On the Windows Server (PowerShell as Administrator):

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /get /subcategory:"Logon"
```

📸 **Screenshot 1:** `auditpol` showing Success and Failure.

## Step 2: Create test accounts

```powershell
$names = "jsmith","mlopez","achen","rpatel","dkim","svc_backup"
foreach ($n in $names) {
  New-LocalUser $n -Password (Read-Host "Password for $n" -AsSecureString)
}
```

(Read-Host keeps passwords out of the script and out of GitHub.)

## Step 3: Attack 1 — brute force (T1110.001)

From Kali, try many passwords against one account over RDP:

```bash
hydra -l administrator -P /usr/share/wordlists/fasttrack.txt -t 2 -W 3 rdp://192.168.56.102
```

Stop it after 20–30 attempts with Ctrl+C.

📸 **Screenshot 2:** hydra running in Kali.

## Step 4: Attack 2 — password spraying (T1110.003)

Try **one** common password against **many** accounts over SMB:

```bash
printf "jsmith\nmlopez\nachen\nrpatel\ndkim\nsvc_backup\nadmin\n" > users.txt
crackmapexec smb 192.168.56.102 -u users.txt -p 'Winter2026!' --continue-on-success
```

## Step 5: Attack 3 — guess that works (T1078)

Set `svc_backup`'s password to something weak **in the lab only**, then run hydra against it until it succeeds. This gives you failures followed by a success, the most important alert.

## Step 6: Export the logs and run the detector

On the Windows Server:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\export_logons.ps1 -Hours 2 -OutFile logons.csv
```

Copy `logons.csv` to the machine with this repo, then:

```bash
python3 -m detector logons.csv --report reports/lab_report.md --json reports/lab_alerts.json
```

You should see all three alerts: **Critical** success-after-failures, **High** spraying, **High/Medium** brute force.

📸 **Screenshot 3:** detector output with the three alerts.

## Step 7: Confirm in Splunk

Paste each search from `splunk/bruteforce_searches.spl` into Splunk (Search & Reporting, last 4 hours). Compare the counts with the detector's.

📸 **Screenshot 4:** the password-spraying search in Splunk.

## Step 8: Read one raw event

In Event Viewer → Windows Logs → Security, open one **4625** event and find:

| Field | Example | Why it matters |
|---|---|---|
| Account Name | administrator | Who was targeted |
| Source Network Address | 192.168.56.101 | Where the attack came from |
| Logon Type | 10 (RDP) or 3 (network) | How they tried to log in |
| Sub Status | 0xC000006A | Wrong password (0xC0000064 = user does not exist) |

## Done when

- [ ] Failed-logon auditing turned on
- [ ] Three attacks run from Kali
- [ ] Detector found all three, and the success-after-failures alert is Critical
- [ ] Splunk searches return the same activity
- [ ] Incident note written (below)
- [ ] Screenshots added to `screenshots/`

## Incident note (5 lines)

```
Date/time:   [when]
What:        Password spraying and brute force from 192.168.56.101; svc_backup logged on after 9 failures
How found:   win-bruteforce-detector on exported 4624/4625 events; confirmed in Splunk
Impact:      svc_backup compromised (lab)
Action:      Reset svc_backup, block 192.168.56.101, lockout policy 5 attempts, alert on spraying
```

## What I learned

- [The difference between brute force and spraying, and why spraying avoids lockouts]
- [What Sub Status codes tell you]
- [Why "success after failures" is the alert that matters most]

## Share it

- **LinkedIn:** screenshot of the three alerts + 3 sentences on how each attack looks in the logs.
- **GitHub:** push your report (no real passwords) and screenshots.
