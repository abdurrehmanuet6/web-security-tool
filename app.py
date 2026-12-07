"""Website Security Configuration Checklist Tool
Flask + Microsoft Access (.accdb) + HTML.  Run:  python app.py"""
import csv
import io
import os
import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

import pyodbc
import requests
from flask import Flask, Response, flash, redirect, render_template, request, url_for

app = Flask(__name__)
app.secret_key = "change-this-secret-key"

DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "security.accdb")
CONN_STR = r"DRIVER={Microsoft Access Driver (*.mdb, *.accdb)};DBQ=" + DB_FILE + ";"
UA = {"User-Agent": "SecurityChecklistTool/1.0 (student project)"}

SEC_HEADERS = [
    ("Strict-Transport-Security", "Forces browsers to always use HTTPS",
     "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains", 4),
    ("Content-Security-Policy", "Blocks injected scripts (XSS protection)",
     "Add a Content-Security-Policy header, e.g. default-src 'self'", 5),
    ("X-Frame-Options", "Stops other sites framing your pages (clickjacking)",
     "Add: X-Frame-Options: SAMEORIGIN", 3),
    ("X-Content-Type-Options", "Stops browsers guessing file types",
     "Add: X-Content-Type-Options: nosniff", 3),
    ("Referrer-Policy", "Controls how much URL data is shared with other sites",
     "Add: Referrer-Policy: strict-origin-when-cross-origin", 2),
    ("Permissions-Policy", "Limits camera, microphone and location access",
     "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()", 2),
]

MANUAL = [
    ("m_backup", "Backups are taken regularly and restore-tested"),
    ("m_2fa", "Two-factor login is enabled for admin accounts"),
    ("m_update", "CMS, plugins and server software are up to date"),
    ("m_waf", "A web application firewall (WAF) is in use"),
    ("m_pass", "A strong password policy is enforced"),
    ("m_log", "Access logs are monitored for suspicious activity"),
    ("m_input", "All user input is validated and sanitised"),
    ("m_dir", "Directory listing is disabled on the server"),
]


def db():
    return pyodbc.connect(CONN_STR, autocommit=True)


def init_db():
    """Create security.accdb (needs pywin32 + Access engine) and the tables."""
    if not os.path.exists(DB_FILE):
        import win32com.client
        win32com.client.Dispatch("ADOX.Catalog").Create(
            "Provider=Microsoft.ACE.OLEDB.12.0;Data Source=" + DB_FILE)
    con = db()
    cur = con.cursor()
    tables = [t.table_name for t in cur.tables(tableType="TABLE")]
    if "Scans" not in tables:
        cur.execute("CREATE TABLE Scans (ID AUTOINCREMENT PRIMARY KEY, Url TEXT(255), "
                    "Score INTEGER, Grade TEXT(2), ScanDate DATETIME, Notes TEXT(255))")
    if "Results" not in tables:
        cur.execute("CREATE TABLE Results (ID AUTOINCREMENT PRIMARY KEY, ScanID INTEGER, "
                    "CheckName TEXT(100), Outcome TEXT(10), Detail TEXT(255), "
                    "Advice TEXT(255), Weight INTEGER)")
    con.close()


def cert_days_left(host):
    """Days until the SSL certificate expires (raises on an invalid cert)."""
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=6) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            expiry = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
    return int((expiry - datetime.utcnow().timestamp()) // 86400)


def grade_for(score):
    for limit, letter in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= limit:
            return letter
    return "F"


def run_scan(raw_url, ticked):
    """Run every automatic check + the manual checklist. Returns (url, results)."""
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    host = urlparse(url).hostname
    if not host or "." not in host:
        raise ValueError("Please enter a valid website address, e.g. example.com")

    out = []

    def add(name, outcome, detail, advice, weight):
        out.append(dict(name=name, outcome=outcome, detail=detail[:250],
                        advice=advice[:250], weight=weight))


    uses_https = True
    try:
        resp = requests.get("https://" + host, timeout=8, headers=UA)
    except requests.RequestException:
        uses_https = False
        try:
            resp = requests.get("http://" + host, timeout=8, headers=UA)
        except requests.RequestException:
            raise ValueError("Could not reach " + host + ". Check the address and your internet.")

    if uses_https:
        add("HTTPS enabled", "pass", "The site loads over HTTPS.", "", 6)
    else:
        add("HTTPS enabled", "fail", "The site only works over plain HTTP.",
            "Install an SSL/TLS certificate (free from Let's Encrypt).", 6)

    try:
        r = requests.get("http://" + host, timeout=6, allow_redirects=False, headers=UA)
        if r.headers.get("Location", "").startswith("https://"):
            add("HTTP redirects to HTTPS", "pass", "Visitors on HTTP are sent to HTTPS.", "", 3)
        else:
            add("HTTP redirects to HTTPS", "fail", "HTTP is not redirected to HTTPS.",
                "Add a 301 redirect from http:// to https://.", 3)
    except requests.RequestException:
        add("HTTP redirects to HTTPS", "warn", "Port 80 did not answer.", "Redirect HTTP to HTTPS.", 3)

    try:
        days = cert_days_left(host)
        if days < 0:
            add("SSL certificate valid", "fail", "Certificate expired %d days ago." % -days,
                "Renew the certificate immediately.", 5)
        elif days < 21:
            add("SSL certificate valid", "warn", "Certificate expires in %d days." % days,
                "Renew the certificate soon (enable auto-renew).", 5)
        else:
            add("SSL certificate valid", "pass", "Valid, expires in %d days." % days, "", 5)
    except Exception:
        add("SSL certificate valid", "fail", "Certificate is invalid or missing.",
            "Install a certificate from a trusted authority.", 5)

    for name, why, fix, weight in SEC_HEADERS:
        if name.lower() in (k.lower() for k in resp.headers):
            add(name, "pass", why + " - header present.", "", weight)
        else:
            add(name, "fail", why + " - header missing.", fix, weight)

    server = resp.headers.get("Server", "")
    powered = resp.headers.get("X-Powered-By", "")
    if any(ch.isdigit() for ch in server) or powered:
        add("Technology hidden", "warn", "Reveals: %s %s" % (server, powered),
            "Hide version numbers in Server / X-Powered-By headers.", 2)
    else:
        add("Technology hidden", "pass", "No version details leaked.", "", 2)

    cookies = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw.headers, "getlist") else []
    if not cookies:
        add("Cookie flags", "pass", "No cookies set on the home page.", "", 3)
    elif all("secure" in c.lower() and "httponly" in c.lower() for c in cookies):
        add("Cookie flags", "pass", "All cookies use Secure and HttpOnly.", "", 3)
    else:
        add("Cookie flags", "fail", "Some cookies miss Secure or HttpOnly.",
            "Set the Secure, HttpOnly and SameSite flags on cookies.", 3)

    base = resp.url.rstrip("/")
    exposed = []
    for path in (".env", ".git/config"):
        try:
            r = requests.get(base + "/" + path, timeout=5, headers=UA)
            if r.status_code == 200 and "html" not in r.headers.get("Content-Type", "") and r.text:
                exposed.append(path)
        except requests.RequestException:
            pass
    if exposed:
        add("Sensitive files hidden", "fail", "Publicly readable: " + ", ".join(exposed),
            "Block access to these files in your web server config.", 6)
    else:
        add("Sensitive files hidden", "pass", ".env and .git/config are not exposed.", "", 6)
    for path, label, weight in (("security.txt", "security.txt published", 1),
                                ("robots.txt", "robots.txt present", 1)):
        url_try = base + ("/.well-known/" if path == "security.txt" else "/") + path
        try:
            ok = requests.get(url_try, timeout=5, headers=UA).status_code == 200
        except requests.RequestException:
            ok = False
        add(label, "pass" if ok else "warn", "Found." if ok else "Not found.",
            "" if ok else "Add /" + path + " to your site.", weight)

    for key, text in MANUAL:
        done = key in ticked
        add(text, "pass" if done else "warn", "Confirmed by you." if done else "Not confirmed.",
            "" if done else "Review this item with your team.", 2)

    return resp.url, out


def score_of(results):
    value = {"pass": 1, "warn": 0.5, "fail": 0}
    total = sum(r["weight"] for r in results)
    earned = sum(r["weight"] * value[r["outcome"]] for r in results)
    return round(earned / total * 100)


@app.template_filter("tone")
def tone(score):
    return "good" if score >= 75 else "mid" if score >= 50 else "bad"


@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    con = db()
    cur = con.cursor()
    cur.execute("SELECT ID, Url, Score, Grade, ScanDate FROM Scans "
                "WHERE Url LIKE ? ORDER BY ScanDate DESC", "%" + q + "%")
    scans = cur.fetchall()
    con.close()
    total = len(scans)
    avg = round(sum(s.Score for s in scans) / total) if total else 0
    best = max((s.Score for s in scans), default=0)
    return render_template("index.html", scans=scans, total=total, avg=avg,
                           best=best, q=q, manual=MANUAL)


@app.route("/scan", methods=["POST"])
def scan():
    ticked = request.form.getlist("manual")
    try:
        url, results = run_scan(request.form.get("url", ""), ticked)
    except ValueError as err:
        flash(str(err), "error")
        return redirect(url_for("index"))
    score = score_of(results)
    con = db()
    cur = con.cursor()
    cur.execute("INSERT INTO Scans (Url, Score, Grade, ScanDate, Notes) VALUES (?,?,?,?,?)",
                url[:255], score, grade_for(score), datetime.now(),
                request.form.get("notes", "")[:250])
    scan_id = cur.execute("SELECT @@IDENTITY").fetchone()[0]
    for r in results:
        cur.execute("INSERT INTO Results (ScanID, CheckName, Outcome, Detail, Advice, Weight) "
                    "VALUES (?,?,?,?,?,?)", scan_id, r["name"][:100], r["outcome"],
                    r["detail"], r["advice"], r["weight"])
    con.close()
    flash("Scan finished: score %d%%" % score, "ok")
    return redirect(url_for("result", scan_id=scan_id))


@app.route("/scan/<int:scan_id>")
def result(scan_id):
    con = db()
    cur = con.cursor()
    cur.execute("SELECT ID, Url, Score, Grade, ScanDate, Notes FROM Scans WHERE ID=?", scan_id)
    scan_row = cur.fetchone()
    if not scan_row:
        con.close()
        return redirect(url_for("index"))
    cur.execute("SELECT CheckName, Outcome, Detail, Advice FROM Results WHERE ScanID=? ORDER BY ID", scan_id)
    rows = cur.fetchall()
    con.close()
    counts = {k: sum(1 for r in rows if r.Outcome == k) for k in ("pass", "warn", "fail")}
    return render_template("result.html", s=scan_row, rows=rows, counts=counts)


@app.route("/delete/<int:scan_id>", methods=["POST"])
def delete(scan_id):
    con = db()
    cur = con.cursor()
    cur.execute("DELETE FROM Results WHERE ScanID=?", scan_id)
    cur.execute("DELETE FROM Scans WHERE ID=?", scan_id)
    con.close()
    flash("Scan deleted.", "ok")
    return redirect(url_for("index"))


@app.route("/export")
def export():
    con = db()
    cur = con.cursor()
    cur.execute("SELECT ID, Url, Score, Grade, ScanDate, Notes FROM Scans ORDER BY ScanDate DESC")
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Website", "Score", "Grade", "Date", "Notes"])
    for r in cur.fetchall():
        writer.writerow(list(r))
    con.close()
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=scans.csv"})


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=False)
