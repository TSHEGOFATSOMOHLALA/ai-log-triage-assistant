"""Rule-based detector: brute force (SSH) and port scans (firewall)."""
import json, re
from collections import defaultdict
from datetime import datetime

BRUTE_THRESHOLD, BRUTE_WINDOW = 5, 60      # failures within seconds
SCAN_THRESHOLD, SCAN_WINDOW = 10, 60       # distinct ports within seconds
FAIL_RE = re.compile(r"^(\S+ \S+) .*Failed password for (\S+) from (\S+)")
DROP_RE = re.compile(r"^(\S+ \S+) FW DROP SRC=(\S+) .*DPT=(\d+)")

def parse_time(s): return datetime.strptime(s, "%Y-%m-%d %H:%M:%S")

def detect_brute_force(path="auth.log"):
    events = defaultdict(list)                # ip -> [(time, user)]
    for line in open(path):
        m = FAIL_RE.match(line)
        if m: events[m[3]].append((parse_time(m[1]), m[2]))
    findings = []
    for ip, ev in events.items():
        ev.sort(); best = 0; j = 0
        for i in range(len(ev)):              # sliding window
            while (ev[i][0] - ev[j][0]).total_seconds() > BRUTE_WINDOW: j += 1
            best = max(best, i - j + 1)
        if best >= BRUTE_THRESHOLD:
            succ = any(l for l in open(path) if f"Accepted password" in l and f"from {ip} " in l)
            findings.append({"type": "brute_force", "ip": ip, "internal": ip.startswith("10."), "login_succeeded_later": succ, "count": len(ev), "peak_in_window": best,
                             "users": sorted({u for _, u in ev}), "first": str(ev[0][0]), "last": str(ev[-1][0])})
    return findings

def detect_port_scans(path="firewall.log"):
    events = defaultdict(list)                # ip -> [(time, port)]
    for line in open(path):
        m = DROP_RE.match(line)
        if m: events[m[2]].append((parse_time(m[1]), int(m[3])))
    findings = []
    for ip, ev in events.items():
        ev.sort(); best = 0; j = 0
        for i in range(len(ev)):
            while (ev[i][0] - ev[j][0]).total_seconds() > SCAN_WINDOW: j += 1
            best = max(best, len({p for _, p in ev[j:i + 1]}))
        if best >= SCAN_THRESHOLD:
            findings.append({"type": "port_scan", "ip": ip, "internal": ip.startswith("10."), "distinct_ports": len({p for _, p in ev}),
                             "peak_in_window": best, "first": str(ev[0][0]), "last": str(ev[-1][0])})
    return findings

def run_all(): return detect_brute_force() + detect_port_scans()

if __name__ == "__main__":
    found = run_all()
    json.dump(found, open("findings.json", "w"), indent=2)
    for f in found: print(f["type"], f["ip"], "peak", f["peak_in_window"])
