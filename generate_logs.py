"""Creates SAMPLE (simulated) logs in both supported formats.
The data is fake: it is only for testing the monitor."""
import random
from datetime import datetime, timedelta

random.seed(42)
USERS = ["alice", "bob", "carol", "admin", "root"]
NORMAL_IPS = ["192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.0.5"]
START = datetime(2026, 11, 20, 8, 0, 0)

events = []

# 1. Normal activity: mostly success, sometimes a typo
t = START
for _ in range(300):
    t += timedelta(seconds=random.randint(20, 300))
    status = "SUCCESS" if random.random() < 0.9 else "FAILED"
    events.append((t, random.choice(NORMAL_IPS), random.choice(USERS), status))

# 2. Brute force: one IP, same usernames, many fast failures
t = START + timedelta(hours=2)
for _ in range(22):
    t += timedelta(seconds=random.randint(1, 20))
    events.append((t, "203.0.113.50", random.choice(["admin", "root"]), "FAILED"))

# 3. Password spraying: one IP, many different usernames
t = START + timedelta(hours=4)
for user in ["alice", "bob", "carol", "admin", "root", "guest", "test"]:
    t += timedelta(seconds=random.randint(5, 30))
    events.append((t, "198.51.100.77", user, "FAILED"))

# 4. Possible compromise: many failures then a success
t = START + timedelta(hours=5)
for _ in range(8):
    t += timedelta(seconds=random.randint(2, 15))
    events.append((t, "192.0.2.99", "admin", "FAILED"))
t += timedelta(seconds=10)
events.append((t, "192.0.2.99", "admin", "SUCCESS"))

events.sort(key=lambda e: e[0])

with open("sample_logs/simple.log", "w") as f:
    for t, ip, user, status in events:
        f.write(f"{t:%Y-%m-%d %H:%M:%S} {ip} {user} {status}\n")

with open("sample_logs/auth.log", "w") as f:
    for t, ip, user, status in events:
        word = "Failed" if status == "FAILED" else "Accepted"
        f.write(f"{t:%b %d %H:%M:%S} server sshd[1234]: "
                f"{word} password for {user} from {ip} port 22 ssh2\n")

print(f"Wrote {len(events)} events to sample_logs/simple.log and sample_logs/auth.log")
