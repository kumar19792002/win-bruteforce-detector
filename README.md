# Windows Brute-Force Login Detector

A Python tool that reads Windows logon logs and tells you, in plain English, when someone is trying to guess passwords on your network.

![Detector output on the sample logs](screenshots/sample_run.png)

It looks for three things:

| Detection | What it means | MITRE ATT&CK |
|---|---|---|
| **Brute force** | One source fails to log in to the same account many times in a few minutes | T1110.001 |
| **Password spraying** | One source tries a few passwords against many different accounts | T1110.003 |
| **Success after failures** | An account logs in right after a string of failures, so the guess may have worked | T1078 |

Each alert includes the source IP, the accounts involved, the time window, the evidence lines, and what to do next.

## Why I built it

My SOC home lab has Kali Linux and Windows VMs sending logs to Splunk. I wanted a small tool that does the same triage without Splunk, so I could understand exactly how these detections work: the event IDs, the thresholds, and the time windows.

## How it works

1. Export logon events from Windows with the included PowerShell script (Event ID **4625** = failed logon, **4624** = successful logon).
2. The detector groups failures by source IP and account and slides a time window over them to find bursts.
3. It translates Windows failure codes into plain reasons (for example `0xC000006A` = wrong password, `0xC0000064` = user does not exist).
4. It prints alerts sorted by severity and can save a Markdown incident report and a JSON file.

No external packages are needed. It runs on Python 3.9+ on Windows, macOS or Linux.

## Quick start

```bash
git clone https://github.com/kumar19792002/win-bruteforce-detector.git
cd win-bruteforce-detector

# Run on the included sample log (normal activity + 3 attack scenarios)
python3 -m detector samples/security_logons_sample.csv --report report.md
```

Example output:

```
Analyzed 190 logon events (49 failed, 141 successful)

[Critical] Successful logon after repeated failures  (T1078 Valid Accounts)
    'svc_backup' logged on successfully from 192.168.56.103 after 9 failures.

[High] Brute-force password guessing  (T1110.001)
    18 failed logons for 'administrator' from 192.168.56.101 within 5 min.

[High] Password spraying  (T1110.003)
    192.168.56.102 failed against 11 different accounts within 10 min.
```

See [`samples/example_report.md`](samples/example_report.md) for the full Markdown report.

## Use it on your own Windows logs

On the Windows machine, in an **administrator** PowerShell window:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\export_logons.ps1 -Hours 24 -OutFile logons.csv
```

Then:

```bash
python3 -m detector logons.csv --report report.md --json alerts.json
```

Options:

| Option | Default | Meaning |
|---|---|---|
| `--threshold` | 5 | Failed logons that count as brute force |
| `--spray-users` | 5 | Different accounts from one IP that count as spraying |
| `--window` | 5 | Brute-force window in minutes (spraying uses double) |
| `--report` | | Save a Markdown report |
| `--json` | | Save alerts as JSON |

The tool exits with code `2` when it finds High or Critical alerts, so it can be used in scripts.

## Splunk version

[`splunk/bruteforce_searches.spl`](splunk/bruteforce_searches.spl) has the same three detections written as Splunk searches for the Windows add-on field names.

## Full lab walkthrough

[`docs/LAB_GUIDE.md`](docs/LAB_GUIDE.md) walks through running all three attacks from Kali against my Windows Server, catching them with this tool and with Splunk, and writing an incident note.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Project structure

```
detector/        core logic, command line and report writer
scripts/         PowerShell export script and sample-data generator
samples/         sample log, example report and alerts
splunk/          equivalent Splunk searches
tests/           unit tests
```

## Notes

- Only analyze logs from systems you own or are allowed to monitor.
- Built with AI-assisted coding (Claude). Tested with the included sample data and unit tests; the lab walkthrough is in [`docs/LAB_GUIDE.md`](docs/LAB_GUIDE.md).
