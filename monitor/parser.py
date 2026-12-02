import re
from datetime import datetime

SIMPLE = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (\S+) (\S+) (SUCCESS|FAILED)$"
)
LINUX = re.compile(
    r"^(\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"(Failed|Accepted) password for (?:invalid user )?(\S+) from (\S+) port \d+"
)


def parse_line(line, year=2026):
    """Return {'time', 'ip', 'username', 'status'} or None if the line is not valid."""
    line = line.strip()

    m = SIMPLE.match(line)
    if m:
        time = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
        return {"time": time, "ip": m.group(2), "username": m.group(3),
                "status": m.group(4)}

    m = LINUX.match(line)
    if m:
        # Linux logs have no year, so we add it ourselves
        time = datetime.strptime(f"{year} {m.group(1)}", "%Y %b %d %H:%M:%S")
        status = "FAILED" if m.group(2) == "Failed" else "SUCCESS"
        return {"time": time, "ip": m.group(4), "username": m.group(3),
                "status": status}

    return None


def parse_text(text, year=2026):
    """Parse many lines. Returns (events, number_of_bad_lines)."""
    events, bad = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        event = parse_line(line, year)
        if event is None:
            bad += 1
        else:
            events.append(event)
    return events, bad
