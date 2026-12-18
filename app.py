import os, sqlite3, secrets, base64
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "vault.db")
ITERATIONS = 600_000
# Demo app: the encryption key is kept in server memory and is cleared on logout/restart.
ACTIVE_KEYS = {}

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return kdf.derive(password.encode("utf-8"))

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS vault (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            salt BLOB NOT NULL,
            verifier BLOB NOT NULL,
            key_salt BLOB NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service TEXT NOT NULL,
            username TEXT NOT NULL,
            encrypted_password BLOB NOT NULL,
            nonce BLOB NOT NULL,
            notes TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )""")

def is_setup():
    with db() as con:
        return con.execute("SELECT 1 FROM vault WHERE id=1").fetchone() is not None

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        sid = session.get("sid")
        if not sid or sid not in ACTIVE_KEYS:
            session.clear()
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

@app.route("/", methods=["GET"])
def index():
    return redirect(url_for("dashboard") if session.get("sid") in ACTIVE_KEYS else url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("sid") in ACTIVE_KEYS:
        return redirect(url_for("dashboard"))
    setup = not is_setup()
    if request.method == "POST":
        password = request.form.get("master_password", "")
        if len(password) < 10:
            flash("Master Password must be at least 10 characters.", "error")
            return render_template("login.html", setup=setup)
        if setup:
            salt, key_salt = secrets.token_bytes(16), secrets.token_bytes(16)
            verifier = derive_key(password, salt)
            with db() as con:
                con.execute("INSERT INTO vault (id, salt, verifier, key_salt) VALUES (1, ?, ?, ?)",
                            (salt, verifier, key_salt))
            key = derive_key(password, key_salt)
            flash("Your vault has been created. Keep your master password safe.", "success")
        else:
            with db() as con:
                record = con.execute("SELECT salt, verifier, key_salt FROM vault WHERE id=1").fetchone()
            candidate = derive_key(password, record["salt"])
            if not secrets.compare_digest(candidate, record["verifier"]):
                flash("Incorrect master password.", "error")
                return render_template("login.html", setup=False)
            key = derive_key(password, record["key_salt"])
        sid = secrets.token_urlsafe(32)
        ACTIVE_KEYS[sid] = key
        session.clear()
        session["sid"] = sid
        return redirect(url_for("dashboard"))
    return render_template("login.html", setup=setup)

@app.route("/dashboard")
@login_required
def dashboard():
    sid = session["sid"]
    key = ACTIVE_KEYS[sid]
    items = []
    with db() as con:
        rows = con.execute("SELECT * FROM entries ORDER BY service COLLATE NOCASE").fetchall()
    for row in rows:
        try:
            password = AESGCM(key).decrypt(row["nonce"], row["encrypted_password"], None).decode("utf-8")
        except Exception:
            password = "[Unable to decrypt]"
        items.append({
            "id": row["id"], "service": row["service"], "username": row["username"],
            "password": password, "notes": row["notes"] or "", "created_at": row["created_at"]
        })
    return render_template("dashboard.html", items=items)

@app.route("/add", methods=["POST"])
@login_required
def add():
    service = request.form.get("service", "").strip()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    notes = request.form.get("notes", "").strip()
    if not service or not username or not password:
        flash("Please fill in service, username/email, and password.", "error")
        return redirect(url_for("dashboard"))
    if len(service) > 100 or len(username) > 150 or len(password) > 2000 or len(notes) > 1000:
        flash("One or more fields are too long.", "error")
        return redirect(url_for("dashboard"))
    nonce = secrets.token_bytes(12)
    encrypted = AESGCM(ACTIVE_KEYS[session["sid"]]).encrypt(nonce, password.encode("utf-8"), None)
    with db() as con:
        con.execute("""INSERT INTO entries (service, username, encrypted_password, nonce, notes)
                       VALUES (?, ?, ?, ?, ?)""", (service, username, encrypted, nonce, notes))
    flash("Password saved securely.", "success")
    return redirect(url_for("dashboard"))

@app.route("/delete/<int:entry_id>", methods=["POST"])
@login_required
def delete(entry_id):
    with db() as con:
        con.execute("DELETE FROM entries WHERE id=?", (entry_id,))
    flash("Entry deleted.", "success")
    return redirect(url_for("dashboard"))

@app.route("/logout", methods=["POST"])
def logout():
    sid = session.get("sid")
    if sid:
        ACTIVE_KEYS.pop(sid, None)
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))

@app.route("/generate-password")
@login_required
def generate_password():
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*+-_"
    password = "".join(secrets.choice(alphabet) for _ in range(20))
    return jsonify({"password": password})

@app.errorhandler(404)
def not_found(_):
    return render_template("login.html", setup=not is_setup()), 404

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
