# Security Log Monitor

A Python + Flask tool that analyzes server login logs and shows attacks on a web dashboard.

## What it does
- Reads login logs in **two formats**: a simple format and the Linux `auth.log` (sshd) format
- Stores events in a **SQLite** database
- Detects **three types of attack**:
  1. **Brute force**: same IP, 5+ failed logins within 10 minutes
  2. **Password spraying**: same IP tries 4+ different usernames within 10 minutes
  3. **Possible compromise**: a successful login right after 5+ failures from the same IP
- Dashboard with summary cards, failed-logins-per-hour chart, alert table, top IPs and top usernames
- Download alerts as **CSV**
- Unit tests for the parser and every detector

## Project structure
    app.py                 Flask web app (routes)
    generate_logs.py       creates SIMULATED sample logs
    monitor/parser.py      log line -> event
    monitor/database.py    all SQLite code
    monitor/detector.py    the three detectors
    templates/index.html   dashboard page
    tests/test_monitor.py  unit tests
    sample_logs/           simulated test logs

## Run
    pip install -r requirements.txt
    python generate_logs.py
    python app.py
Open http://127.0.0.1:5000 and upload `sample_logs/simple.log` or `sample_logs/auth.log`.

Run the tests:

    python -m unittest discover tests

## Important note
The sample logs are **simulated** by `generate_logs.py`, not taken from a real server.
The detection logic works on any log in the supported formats.

## Limitations
- Only two log formats; thresholds are fixed, not tuned on real traffic
- Detection only, it does not block IPs
- Each upload replaces the previous data
- Local use only: no login on the dashboard, so do not expose it to the internet

## Future work
- Block or rate-limit suspicious IPs
- IP geolocation
- Email alerts
- Configurable thresholds on the dashboard
