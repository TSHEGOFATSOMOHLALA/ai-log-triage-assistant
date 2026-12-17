# AI Log Triage Assistant

Detects SSH brute-force attacks and port scans in logs, then uses an LLM to explain and rate each alert, and measures how accurate that triage is.

## Status
- [x] Log generator (`generate_logs.py`) with ground-truth labels
- [x] Rule-based detector (`detector.py`), sliding-window thresholds
- [x] Detector evaluation (`evaluate_detector.py`)
- [x] Triage step (`triage.py`): Claude API with JSON output, plus an offline fallback
- [x] Triage evaluation against labels (`evaluate_triage.py`, `make_prompt.py`, `score_manual.py`)
- [ ] FastAPI dashboard
- [ ] Larger, messier test set and repeatability checks

## Run
    python generate_logs.py
    python detector.py
    python evaluate_detector.py

## AI triage
**Option 1: Claude API** (`triage.py`; written but not yet tested with a live key)

    pip install anthropic
    $env:ANTHROPIC_API_KEY="your-key"    # PowerShell
    python evaluate_triage.py

**Option 2: manual run in the Claude chat (no API credit needed)**

    python make_prompt.py     # writes prompt.txt, paste it into a NEW Claude chat
    # save the JSON reply as answers.json
    python score_manual.py

Without a key, `evaluate_triage.py` runs an offline heuristic ("internal = safe"). It is not an LLM and serves as the baseline.

## Results
- **Rule-based detector:** 6 of 7 attacks caught, 3 false alarms, 1 miss. The miss is a slow brute-force attack (1 attempt per 30 s) that slips under the 60 s window.
- **Offline baseline ("internal = safe"):** 7/9 on flagged alerts. It trusts a compromised internal laptop and flags a staff member who mistyped their password from home.
- **Claude (manual run in the chat, one batch):** 9/9 on the same alerts, including both hard cases.

## Limitations
- Small synthetic test set (9 alerts), a single run, and repeatability not tested.
- The LLM only sees alerts the detector raises, so it cannot catch the slow attack the detector misses.
- Next: a bigger, messier test set, and checking whether severity ratings stay consistent across runs.
