"""Triage detector findings with an LLM (Claude API). Falls back to an offline heuristic if no API key."""
import json, os, re
from detector import run_all

MODEL = "claude-sonnet-5-5"
SYSTEM = """You are a SOC analyst assistant. You receive one alert from a rule-based detector as JSON.
Decide if it is a real attack or a false alarm. Reply with JSON only, no other text:
{"verdict": "attack" or "benign", "severity": "low" | "medium" | "high", "explanation": "<2 sentences, plain English>", "action": "<one concrete next step>"}
Use only the facts in the alert. If unsure, say so in the explanation."""

def triage_llm(finding):
    import anthropic                                   # pip install anthropic
    client = anthropic.Anthropic()                     # reads ANTHROPIC_API_KEY
    msg = client.messages.create(model=MODEL, max_tokens=400, system=SYSTEM,
                                 messages=[{"role": "user", "content": json.dumps(finding)}])
    text = msg.content[0].text
    m = re.search(r"\{.*\}", text, re.S)               # tolerate stray text around the JSON
    return json.loads(m.group(0)) if m else {"verdict": "error", "severity": "low", "explanation": text, "action": "review manually"}

def triage_offline(finding):
    """NOT an LLM. A simple heuristic so the pipeline runs without an API key."""
    internal = finding.get("internal")
    return {"verdict": "benign" if internal else "attack", "severity": "low" if internal else "high",
            "explanation": "OFFLINE HEURISTIC: internal source treated as benign." if internal else "OFFLINE HEURISTIC: external source treated as an attack.",
            "action": "review manually"}

def triage_all():
    use_llm = bool(os.environ.get("ANTHROPIC_API_KEY"))
    print("Mode:", "Claude API" if use_llm else "OFFLINE heuristic (set ANTHROPIC_API_KEY for the LLM)")
    out = []
    for f in run_all():
        out.append({"alert": f, "triage": (triage_llm if use_llm else triage_offline)(f)})
    return out, ("llm" if use_llm else "offline")

if __name__ == "__main__":
    results, mode = triage_all()
    json.dump({"mode": mode, "results": results}, open("triage_results.json", "w"), indent=2)
    for r in results: print(r["alert"]["ip"], "->", r["triage"]["verdict"], r["triage"]["severity"])
