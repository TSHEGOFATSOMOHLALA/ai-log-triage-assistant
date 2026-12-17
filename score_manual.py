"""Score the answers you saved in answers.json against labels.json."""
import json, re
truth = {t["ip"]: t for t in json.load(open("labels.json"))}
text = open("answers.json").read()
answers = json.loads(re.search(r"\[.*\]", text, re.S).group(0))     # ignores ``` fences or extra text
right = 0
for a in answers:
    t = truth[a["ip"]]; want = "benign" if t["label"] == "benign" else "attack"; got = a["verdict"]
    right += want == got
    if want != got: print(f"WRONG {a['ip']}: said {got}, truth {want} ({t['note']}) | {a['explanation']}")
print(f"[manual Claude chat] accuracy on flagged alerts: {right}/{len(answers)}")
