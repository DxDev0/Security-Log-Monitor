"""Web dashboard. Run:  python app.py   then open http://127.0.0.1:5000"""
import csv
import io
import os

from flask import Flask, Response, redirect, render_template, request, url_for

from monitor import database, detector, parser

app = Flask(__name__)
app.config["DB_FILE"] = os.path.join(os.path.dirname(__file__), "logs.db")
STATE = {"bad_lines": 0, "message": ""}


def current_data():
    conn = database.connect(app.config["DB_FILE"])
    try:
        events = database.all_events(conn)
        return {
            "summary": database.summary(conn),
            "top_ips": database.top_ips(conn),
            "top_users": database.top_usernames(conn),
            "hourly": database.failed_per_hour(conn),
            "alerts": detector.run_all(events),
        }
    finally:
        conn.close()


@app.route("/")
def index():
    return render_template("index.html", d=current_data(), state=STATE)


@app.route("/upload", methods=["POST"])
def upload():
    file = request.files.get("logfile")
    if not file or file.filename == "":
        STATE["message"] = "Please choose a log file first."
        return redirect(url_for("index"))

    text = file.read().decode("utf-8", errors="ignore")
    events, bad = parser.parse_text(text)
    conn = database.connect(app.config["DB_FILE"])
    database.replace_events(conn, events)
    conn.close()

    STATE["bad_lines"] = bad
    STATE["message"] = f"Loaded {len(events)} events. Skipped {bad} bad lines."
    return redirect(url_for("index"))


@app.route("/alerts.csv")
def alerts_csv():
    alerts = current_data()["alerts"]
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["time", "type", "severity", "ip", "detail"])
    for a in alerts:
        writer.writerow([a["time"], a["type"], a["severity"], a["ip"], a["detail"]])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=alerts.csv"})


if __name__ == "__main__":
    app.run(debug=True)
