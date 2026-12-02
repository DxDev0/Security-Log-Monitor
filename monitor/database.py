"""Database layer: all SQLite code lives here."""
import sqlite3

DB_FILE = "logs.db"


def connect(path=DB_FILE):
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS logins "
        "(time TEXT, ip TEXT, username TEXT, status TEXT)"
    )
    return conn


def replace_events(conn, events):
    """Delete old data and store the new events."""
    conn.execute("DELETE FROM logins")
    conn.executemany(
        "INSERT INTO logins VALUES (?, ?, ?, ?)",
        [(e["time"].isoformat(sep=" "), e["ip"], e["username"], e["status"])
         for e in events],
    )
    conn.commit()


def summary(conn):
    """Numbers shown on the dashboard cards."""
    total = conn.execute("SELECT COUNT(*) FROM logins").fetchone()[0]
    failed = conn.execute(
        "SELECT COUNT(*) FROM logins WHERE status='FAILED'").fetchone()[0]
    ips = conn.execute("SELECT COUNT(DISTINCT ip) FROM logins").fetchone()[0]
    return {"total": total, "failed": failed, "success": total - failed,
            "unique_ips": ips}


def top_ips(conn, limit=5):
    return conn.execute(
        "SELECT ip, COUNT(*) c FROM logins WHERE status='FAILED' "
        "GROUP BY ip ORDER BY c DESC LIMIT ?", (limit,)).fetchall()


def top_usernames(conn, limit=5):
    return conn.execute(
        "SELECT username, COUNT(*) c FROM logins WHERE status='FAILED' "
        "GROUP BY username ORDER BY c DESC LIMIT ?", (limit,)).fetchall()


def failed_per_hour(conn):
    """For the chart: number of failed logins in each hour."""
    return conn.execute(
        "SELECT substr(time, 1, 13) || ':00' h, COUNT(*) FROM logins "
        "WHERE status='FAILED' GROUP BY h ORDER BY h").fetchall()


def all_events(conn):
    rows = conn.execute(
        "SELECT time, ip, username, status FROM logins ORDER BY time").fetchall()
    from datetime import datetime
    return [{"time": datetime.fromisoformat(t), "ip": ip, "username": u,
             "status": s} for t, ip, u, s in rows]
