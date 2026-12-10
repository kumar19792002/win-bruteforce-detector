"""Generate a realistic sample log with normal activity plus three attack scenarios.

    python scripts/make_sample.py > samples/security_logons_sample.csv

Scenarios (lab IP ranges only):
  1. Brute force: Kali (192.168.56.101) guesses the 'administrator' password over RDP.
  2. Password spraying: 192.168.56.102 tries one password against many accounts over SMB.
  3. Brute force that works: 192.168.56.103 guesses 'svc_backup' and then logs on.
"""
import csv
import random
import sys
from datetime import datetime, timedelta

random.seed(7)
START = datetime(2026, 12, 1, 8, 0, 0)
USERS = ["bkumar", "jsmith", "mlopez", "achen", "rpatel", "dkim", "svc_backup", "helpdesk"]
OFFICE_IPS = [f"192.168.56.{n}" for n in (10, 11, 12, 13, 14)]
rows = []


def add(t, eid, user, ip, ltype, ws, sub=""):
    rows.append({
        "TimeCreated": t.strftime("%Y-%m-%dT%H:%M:%S"), "EventId": eid,
        "TargetUserName": user, "IpAddress": ip, "LogonType": ltype,
        "WorkstationName": ws, "SubStatus": sub,
    })


# Normal day: successful logons plus a few honest typos.
for i in range(140):
    t = START + timedelta(minutes=random.randint(0, 9 * 60), seconds=random.randint(0, 59))
    user = random.choice(USERS[:6])
    ip = random.choice(OFFICE_IPS)
    if random.random() < 0.08:
        add(t, 4625, user, ip, "2", f"WS-{ip[-2:]}", "0xC000006A")
        add(t + timedelta(seconds=20), 4624, user, ip, "2", f"WS-{ip[-2:]}")
    else:
        add(t, 4624, user, ip, random.choice(["2", "3", "10"]), f"WS-{ip[-2:]}")

# 1. Brute force against administrator over RDP.
t = START + timedelta(hours=2, minutes=14)
for i in range(18):
    add(t + timedelta(seconds=i * 9), 4625, "administrator", "192.168.56.101", "10", "KALI",
        "0xC000006A")

# 2. Password spraying across many accounts.
t = START + timedelta(hours=4, minutes=2)
for i, user in enumerate(USERS + ["guest", "test", "admin"]):
    sub = "0xC0000064" if user in ("test", "admin") else "0xC000006A"
    add(t + timedelta(seconds=i * 25), 4625, user, "192.168.56.102", "3", "UNKNOWN", sub)

# 3. Brute force that succeeds.
t = START + timedelta(hours=6, minutes=40)
for i in range(9):
    add(t + timedelta(seconds=i * 12), 4625, "svc_backup", "192.168.56.103", "3", "KALI",
        "0xC000006A")
add(t + timedelta(seconds=9 * 12 + 5), 4624, "svc_backup", "192.168.56.103", "3", "KALI")

rows.sort(key=lambda r: r["TimeCreated"])
w = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]))
w.writeheader()
w.writerows(rows)
