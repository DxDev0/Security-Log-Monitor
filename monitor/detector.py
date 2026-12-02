"""Detectors: each function looks at events and returns a list of alerts.
An event is a dict: {'time': datetime, 'ip': str, 'username': str, 'status': str}
An alert is a dict: {'type', 'severity', 'ip', 'time', 'detail'}
"""
from collections import defaultdict


def _group_by_ip(events, status):
    groups = defaultdict(list)
    for e in sorted(events, key=lambda e: e["time"]):
        if e["status"] == status:
            groups[e["ip"]].append(e)
    return groups


def brute_force(events, max_fails=5, window=600):
    """Same IP fails max_fails times or more within `window` seconds."""
    alerts = []
    for ip, fails in _group_by_ip(events, "FAILED").items():
        for i in range(len(fails) - max_fails + 1):
            gap = (fails[i + max_fails - 1]["time"] - fails[i]["time"]).total_seconds()
            if gap <= window:
                alerts.append({
                    "type": "Brute force", "severity": "High", "ip": ip,
                    "time": fails[i]["time"],
                    "detail": f"{len(fails)} failed logins in total, "
                              f"{max_fails} within {int(gap)} seconds",
                })
                break  # one alert per IP is enough
    return alerts


def password_spraying(events, min_users=4, window=600):
    """Same IP tries many DIFFERENT usernames within `window` seconds."""
    alerts = []
    for ip, fails in _group_by_ip(events, "FAILED").items():
        start = 0
        for end in range(len(fails)):
            # move the start of the window forward until it fits in `window`
            while (fails[end]["time"] - fails[start]["time"]).total_seconds() > window:
                start += 1
            users = {f["username"] for f in fails[start:end + 1]}
            if len(users) >= min_users:
                alerts.append({
                    "type": "Password spraying", "severity": "Medium", "ip": ip,
                    "time": fails[end]["time"],
                    "detail": f"{len(users)} different usernames tried: "
                              f"{', '.join(sorted(users))}",
                })
                break
    return alerts


def success_after_failures(events, max_fails=5, window=600):
    """A successful login right after many failures = account may be hacked."""
    alerts = []
    fails_by_ip = _group_by_ip(events, "FAILED")
    for e in sorted(events, key=lambda e: e["time"]):
        if e["status"] != "SUCCESS":
            continue
        recent = [f for f in fails_by_ip.get(e["ip"], [])
                  if 0 <= (e["time"] - f["time"]).total_seconds() <= window]
        if len(recent) >= max_fails:
            alerts.append({
                "type": "Possible compromise", "severity": "Critical",
                "ip": e["ip"], "time": e["time"],
                "detail": f"Successful login as '{e['username']}' after "
                          f"{len(recent)} failures in {window // 60} min",
            })
    return alerts


def run_all(events, max_fails=5, window=600):
    """Run every detector and return alerts sorted by time."""
    alerts = (brute_force(events, max_fails, window)
              + password_spraying(events, window=window)
              + success_after_failures(events, max_fails, window))
    return sorted(alerts, key=lambda a: a["time"])
