import os
import json
import tempfile
import threading
from functools import wraps
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, jsonify, send_from_directory, flash
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "CHANGE-THIS-SECRET-KEY-BEFORE-PRODUCTION")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=True,  # PythonAnywhere sites use HTTPS
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 14,
)

_locks = {name: threading.RLock() for name in ("users", "reminders", "expirations", "settings")}
FILES = {
    "users": os.path.join(DATA_DIR, "users.json"),
    "reminders": os.path.join(DATA_DIR, "reminders.json"),
    "expirations": os.path.join(DATA_DIR, "expirations.json"),
    "settings": os.path.join(DATA_DIR, "settings.json"),
}
DEFAULTS = {
    "users": [],
    "reminders": [],
    "expirations": [],
    "settings": {"expiry_warning_days": 7, "sound": True, "vibration": True},
}

def read_data(name):
    path = FILES[name]
    with _locks[name]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return json.loads(json.dumps(DEFAULTS[name]))

def write_data(name, value):
    path = FILES[name]
    with _locks[name]:
        fd, tmp = tempfile.mkstemp(prefix=name + "_", suffix=".tmp", dir=DATA_DIR)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(value, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

def ensure_initial_data():
    for name in FILES:
        if not os.path.exists(FILES[name]):
            write_data(name, DEFAULTS[name])
    users = read_data("users")
    if not users:
        users = [{
            "username": "admin",
            "password_hash": generate_password_hash("admin"),
            "must_change_password": True
        }]
        write_data("users", users)

ensure_initial_data()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("username"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "unauthorized"}), 401
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response

@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("username"):
        return redirect(url_for("index"))
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        users = read_data("users")
        user = next((u for u in users if u.get("username") == username), None)
        if user and check_password_hash(user.get("password_hash", ""), password):
            session.clear()
            session["username"] = username
            session.permanent = True
            return redirect(url_for("index"))
        error = "نام کاربری یا رمز عبور اشتباه است."
    return render_template("login.html", error=error)

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
@login_required
def index():
    return render_template("index.html", username=session.get("username"))

@app.route("/app")
def web_app():
    """The same store UI the Android WebView loads, served for iPhone browsers."""
    response = send_from_directory(os.path.join(app.static_folder, "webapp"), "index.html")
    response.headers["Cache-Control"] = "no-cache"
    return response


@app.route("/service-worker.js")
@login_required
def service_worker():
    response = send_from_directory(app.static_folder, "service-worker.js", mimetype="application/javascript")
    response.headers["Service-Worker-Allowed"] = "/"
    response.headers["Cache-Control"] = "no-cache"
    return response

@app.route("/api/data")
@login_required
def api_data():
    return jsonify({
        "reminders": read_data("reminders"),
        "expirations": read_data("expirations"),
        "settings": read_data("settings"),
        "username": session.get("username")
    })

@app.route("/api/reminders", methods=["POST"])
@login_required
def save_reminder():
    item = request.get_json(silent=True) or {}
    title = str(item.get("title", "")).strip()
    try:
        at = int(item.get("at"))
    except (TypeError, ValueError):
        at = 0
    if not title or not at:
        return jsonify({"error": "عنوان و زمان الزامی است"}), 400
    reminders = read_data("reminders")
    rid = str(item.get("id") or int(datetime.utcnow().timestamp() * 1000))
    record = {
        "id": rid, "title": title, "note": str(item.get("note", ""))[:1000],
        "at": at, "rep": item.get("rep") if item.get("rep") in ("d", "w", "m") else "",
        "cat": item.get("cat") if item.get("cat") in ("shop", "work", "me", "hl") else "shop",
        "done": bool(item.get("done", False)), "notified_at": item.get("notified_at")
    }
    found = False
    for i, old in enumerate(reminders):
        if str(old.get("id")) == rid:
            reminders[i] = record
            found = True
            break
    if not found:
        reminders.append(record)
    write_data("reminders", reminders)
    return jsonify({"ok": True, "item": record})

@app.route("/api/reminders/<rid>", methods=["DELETE"])
@login_required
def delete_reminder(rid):
    items = [x for x in read_data("reminders") if str(x.get("id")) != str(rid)]
    write_data("reminders", items)
    return jsonify({"ok": True})

@app.route("/api/reminders/<rid>/done", methods=["POST"])
@login_required
def done_reminder(rid):
    items = read_data("reminders")
    for item in items:
        if str(item.get("id")) == str(rid):
            if item.get("rep"):
                advance_recurring(item)
                item["notified_at"] = None
            else:
                item["done"] = True
            break
    write_data("reminders", items)
    return jsonify({"ok": True})

def advance_recurring(item):
    from datetime import timedelta
    try:
        dt = datetime.fromtimestamp(int(item["at"]) / 1000)
        now = datetime.now()
        step = {"d": timedelta(days=1), "w": timedelta(days=7)}.get(item.get("rep"))
        if step:
            while dt <= now:
                dt += step
        elif item.get("rep") == "m":
            while dt <= now:
                month = dt.month % 12 + 1
                year = dt.year + (1 if dt.month == 12 else 0)
                import calendar
                dt = dt.replace(year=year, month=month, day=min(dt.day, calendar.monthrange(year, month)[1]))
        item["at"] = int(dt.timestamp() * 1000)
    except Exception:
        item["done"] = True

@app.route("/api/expirations", methods=["POST"])
@login_required
def save_expiration():
    item = request.get_json(silent=True) or {}
    name = str(item.get("name", "")).strip()
    try:
        at = int(item.get("at"))
    except (TypeError, ValueError):
        at = 0
    if not name or not at:
        return jsonify({"error": "نام کالا و تاریخ انقضا الزامی است"}), 400
    items = read_data("expirations")
    eid = str(item.get("id") or int(datetime.utcnow().timestamp() * 1000))
    record = {
        "id": eid, "name": name, "at": at,
        "qty": str(item.get("qty", ""))[:200],
        "cat": item.get("cat") if item.get("cat") in ("food", "drug", "care", "oth") else "food"
    }
    found = False
    for i, old in enumerate(items):
        if str(old.get("id")) == eid:
            items[i] = record
            found = True
            break
    if not found:
        items.append(record)
    write_data("expirations", items)
    return jsonify({"ok": True, "item": record})

@app.route("/api/expirations/<eid>", methods=["DELETE"])
@login_required
def delete_expiration(eid):
    items = [x for x in read_data("expirations") if str(x.get("id")) != str(eid)]
    write_data("expirations", items)
    return jsonify({"ok": True})

@app.route("/api/settings", methods=["POST"])
@login_required
def save_settings():
    incoming = request.get_json(silent=True) or {}
    settings = read_data("settings")
    settings["expiry_warning_days"] = max(1, min(90, int(incoming.get("expiry_warning_days", settings.get("expiry_warning_days", 7)))))
    settings["sound"] = bool(incoming.get("sound", True))
    settings["vibration"] = bool(incoming.get("vibration", True))
    write_data("settings", settings)
    return jsonify({"ok": True, "settings": settings})

@app.route("/api/change-password", methods=["POST"])
@login_required
def change_password():
    body = request.get_json(silent=True) or {}
    old = body.get("old_password", "")
    new = body.get("new_password", "")
    users = read_data("users")
    user = next((u for u in users if u.get("username") == session["username"]), None)
    if not user or not check_password_hash(user["password_hash"], old):
        return jsonify({"error": "رمز فعلی صحیح نیست"}), 400
    if len(new) < 8:
        return jsonify({"error": "رمز جدید باید حداقل ۸ کاراکتر باشد"}), 400
    user["password_hash"] = generate_password_hash(new)
    user["must_change_password"] = False
    write_data("users", users)
    return jsonify({"ok": True})

@app.route("/api/due")
@login_required
def due_reminders():
    now = int(datetime.now().timestamp() * 1000)
    items = read_data("reminders")
    due = []
    changed = False
    for item in items:
        if not item.get("done") and int(item.get("at", 0)) <= now and item.get("notified_at") != item.get("at"):
            due.append(item)
            item["notified_at"] = item.get("at")
            changed = True
    if changed:
        write_data("reminders", items)
    return jsonify({"due": due})

# Shared Store API used by the Android application. Personal data stays on-device.
from store_api import register_store_api
register_store_api(app)

if __name__ == "__main__":
    app.run(debug=True)
