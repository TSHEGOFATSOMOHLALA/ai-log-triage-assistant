# AI Log Triage Assistant

Detects SSH brute-force attacks and port scans in logs, then (next step) asks an LLM to explain and rate each alert and measures how accurate it is.

## Status
- [x] Log generator (`generate_logs.py`) with ground-truth labels
- [x] Rule-based detector (`detector.py`), sliding-window thresholds
- [x] Detector evaluation (`evaluate_detector.py`)
- [x] Triage step (`triage.py`): Claude API with JSON output, offline fallback
- [x] Triage evaluation (`evaluate_triage.py`)
- [ ] FastAPI dashboard

## Run
    python3 generate_logs.py
    python3 detector.py
    python3 evaluate_detector.py

## Run the AI step
    pip install anthropic
    set ANTHROPIC_API_KEY=your-key   (PowerShell: $env:ANTHROPIC_API_KEY="your-key")
    python3 evaluate_triage.py
Without a key it runs an offline heuristic (not an LLM) that treats internal IPs as safe; it is the baseline to beat.

## Results so far
Rule-based detector: 5 true positives, 0 false alarms, 1 miss. It misses a slow brute-force attack (1 attempt per 30 s) because the window is 60 s. That limit is a finding, not a bug.
