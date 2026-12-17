"""Generate sample auth and firewall logs plus ground-truth labels."""
import json, random
from datetime import datetime, timedelta

random.seed(42)
START = datetime(2026, 12, 10, 8, 0, 0)
auth, fw, truth = [], [], []

def ts(sec): return (START + timedelta(seconds=sec)).strftime("%Y-%m-%d %H:%M:%S")
def fail(sec, user, ip): auth.append((sec, f"{ts(sec)} sshd[{random.randint(1000,9999)}]: Failed password for {user} from {ip} port {random.randint(30000,60000)}"))
def ok(sec, user, ip): auth.append((sec, f"{ts(sec)} sshd[{random.randint(1000,9999)}]: Accepted password for {user} from {ip} port {random.randint(30000,60000)}"))
def drop(sec, ip, port): fw.append((sec, f"{ts(sec)} FW DROP SRC={ip} DST=10.0.0.10 DPT={port}"))

# normal activity: staff log in, occasional single typo
staff = {"thandi": "10.0.0.21", "sipho": "10.0.0.22", "lerato": "10.0.0.23"}
for _ in range(40):
    u = random.choice(list(staff)); t = random.randint(0, 3600)
    if random.random() < 0.2: fail(t - 5, u, staff[u])
    ok(t, u, staff[u])

# tricky benign: one staff member mistypes 3 times, then succeeds
for i in range(3): fail(1800 + i * 10, "sipho", "10.0.0.22")
ok(1840, "sipho", "10.0.0.22")
truth.append({"ip": "10.0.0.22", "label": "benign", "note": "3 typos then success"})

# tricky benign: monitoring host touches 3 ports
for i, p in enumerate([22, 80, 443]): drop(2000 + i, "10.0.0.5", p)
truth.append({"ip": "10.0.0.5", "label": "benign", "note": "monitoring host, 3 ports"})

# brute force attacks
for ip, n, user in [("203.0.113.5", 25, "admin"), ("198.51.100.23", 12, "root"), ("192.0.2.77", 40, "ubuntu")]:
    t0 = random.randint(100, 3000)
    for i in range(n): fail(t0 + i * 2, user, ip)
    truth.append({"ip": ip, "label": "brute_force", "note": f"{n} failures as {user}"})

# slow brute force (hard case: 1 attempt per 30s, should NOT trip a 60s window)
for i in range(8): fail(500 + i * 30, "admin", "203.0.113.99")
truth.append({"ip": "203.0.113.99", "label": "brute_force", "note": "slow attack, detector may miss it"})

# port scans
for ip, ports in [("198.51.100.7", range(1, 41)), ("192.0.2.150", [21,22,23,25,53,80,110,135,139,143,443,445,3306,3389,8080])]:
    t0 = random.randint(100, 3000)
    for i, p in enumerate(ports): drop(t0 + i, ip, p)
    truth.append({"ip": ip, "label": "port_scan", "note": f"{len(list(ports))} ports"})


# tricky benign that the rules WILL flag (this is what the AI step must sort out)
for i in range(7): fail(2500 + i * 5, "backup", "10.0.0.40")      # misconfigured backup script retrying
ok(2540, "backup", "10.0.0.40")
truth.append({"ip": "10.0.0.40", "label": "benign", "note": "backup script retrying, then success"})
for i, p in enumerate(range(20, 32)): drop(2600 + i, "10.0.0.8", p)  # authorised internal vulnerability scan
truth.append({"ip": "10.0.0.8", "label": "benign", "note": "scheduled internal vulnerability scan"})

# hard cases that break the "internal = safe" shortcut
for i in range(30): fail(2700 + i * 2, "administrator", "10.0.0.77")   # compromised internal laptop attacking
truth.append({"ip": "10.0.0.77", "label": "brute_force", "note": "internal host, 30 failures as administrator, never succeeded"})
for i in range(6): fail(2800 + i * 4, "thandi", "41.13.22.9")           # staff member on home Wi-Fi mistyping
ok(2830, "thandi", "41.13.22.9")
truth.append({"ip": "41.13.22.9", "label": "benign", "note": "external staff member, 6 typos then success"})

open("auth.log", "w").write("\n".join(l for _, l in sorted(auth)) + "\n")
open("firewall.log", "w").write("\n".join(l for _, l in sorted(fw)) + "\n")
json.dump(truth, open("labels.json", "w"), indent=2)
print(f"auth.log: {len(auth)} lines | firewall.log: {len(fw)} lines | labels: {len(truth)}")
