import json
from detector import run_all

alerts = run_all()
prompt = """You are a SOC analyst assistant. You receive a list of alerts from a rule-based detector as JSON.
Decide if each one is a real attack or a false alarm. Reply with ONE JSON array only, no other text. Each item must be:
{"ip": "<the alert ip>", "verdict": "attack" or "benign", "severity": "low" or "medium" or "high", "explanation": "<2 sentences, plain English>", "action": "<one concrete next step>"}
Use only the facts in the alert. If unsure, say so in the explanation.

Alerts:
""" + json.dumps(alerts, indent=1)
open("prompt.txt", "w").write(prompt)
print(f"Wrote prompt.txt with {len(alerts)} alerts.")