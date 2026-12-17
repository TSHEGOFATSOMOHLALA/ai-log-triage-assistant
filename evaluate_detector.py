"""Compare rule-based findings to ground-truth labels."""
import json
from detector import run_all
truth = json.load(open("labels.json")); found = {f["ip"]: f["type"] for f in run_all()}
tp = fp = fn = tn = 0
for t in truth:
    attack = t["label"] != "benign"; hit = t["ip"] in found
    if attack and hit: tp += 1
    elif attack: fn += 1; print("MISSED:", t["ip"], t["note"])
    elif hit: fp += 1; print("FALSE ALARM:", t["ip"], t["note"])
    else: tn += 1
print(f"TP={tp} FP={fp} FN={fn} TN={tn}")
