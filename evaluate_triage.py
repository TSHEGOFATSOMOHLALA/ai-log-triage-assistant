"""Score the triage step against labels.json and list every mistake."""
import json
from triage import triage_all
truth = {t["ip"]: t for t in json.load(open("labels.json"))}
results, mode = triage_all(); right = 0
for r in results:
    ip = r["alert"]["ip"]; want = "benign" if truth[ip]["label"] == "benign" else "attack"; got = r["triage"]["verdict"]
    right += want == got
    if want != got: print(f"WRONG {ip}: said {got}, truth {want} ({truth[ip]['note']}) | {r['triage']['explanation']}")
print(f"[{mode}] accuracy on flagged alerts: {right}/{len(results)}")
