from flask import Flask, request, jsonify, session
import sqlite3
import os
import subprocess
import pickle
import base64

app = Flask(__name__)

# VULNERABILITY: hardcoded secret key
app.secret_key = "super-secret-dev-key-123"

# VULNERABILITY: hardcoded credentials
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "admin123"
DB_NAME = "vulnerable_app.db"


def init_db() -> None:
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            is_admin INTEGER DEFAULT 0
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            note TEXT
        )
        """
    )

    # VULNERABILITY: storing passwords in plain text
    cur.execute(
        "INSERT OR IGNORE INTO users (username, password, is_admin) VALUES (?, ?, ?)",
        (ADMIN_USERNAME, ADMIN_PASSWORD, 1),
    )
    cur.execute(
        "INSERT OR IGNORE INTO users (username, password, is_admin) VALUES (?, ?, ?)",
        ("student", "password123", 0),
    )

    cur.execute(
        "INSERT OR IGNORE INTO notes (id, user_id, note) VALUES (?, ?, ?)",
        (1, 1, "Admin payroll note: salary adjustments pending."),
    )
    cur.execute(
        "INSERT OR IGNORE INTO notes (id, user_id, note) VALUES (?, ?, ?)",
        (2, 2, "Student note: remind instructor about project demo."),
    )

    conn.commit()
    conn.close()


@app.route("/")
def home():
    return jsonify(
        {
            "message": "Intentionally vulnerable demo app.",
            "warning": "Do not deploy this application.",
            # VULNERABILITY: sensitive info exposure
            "debug_secret": app.secret_key,
            "default_admin": {"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
        }
    )


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(force=True)
    username = data.get("username", "")
    password = data.get("password", "")

    # VULNERABILITY: weak validation, plain text password storage
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        (username, password),
    )
    conn.commit()
    conn.close()

    return jsonify({"message": "User created", "username": username})


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(force=True)
    username = data.get("username", "")
    password = data.get("password", "")

    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()

    # VULNERABILITY: SQL injection through string concatenation
    query = (
        "SELECT id, username, is_admin FROM users WHERE username = '"
        + username
        + "' AND password = '"
        + password
        + "'"
    )
    print("Executing query:", query)
    cur.execute(query)
    user = cur.fetchone()
    conn.close()

    if user:
        session["user_id"] = user[0]
        session["username"] = user[1]
        session["is_admin"] = user[2]
        return jsonify({"message": "Login successful", "user": user[1], "is_admin": bool(user[2])})

    return jsonify({"message": "Invalid credentials"}), 401


@app.route("/notes/<int:user_id>", methods=["GET"])
def get_notes(user_id: int):
    # VULNERABILITY: broken access control / IDOR
    # Any logged-in user can request notes for any user_id.
    if "user_id" not in session:
        return jsonify({"message": "Please log in first"}), 401

    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()
    cur.execute("SELECT id, note FROM notes WHERE user_id = ?", (user_id,))
    rows = cur.fetchall()
    conn.close()

    return jsonify({"requested_user_id": user_id, "notes": rows})


@app.route("/search")
def search_users():
    keyword = request.args.get("q", "")

    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()

    # VULNERABILITY: SQL injection in search query
    query = "SELECT id, username, password FROM users WHERE username LIKE '%" + keyword + "%'"
    print("Executing search query:", query)
    cur.execute(query)
    rows = cur.fetchall()
    conn.close()

    return jsonify({"results": rows})


@app.route("/download")
def download_file():
    filename = request.args.get("name", "")

    # VULNERABILITY: path traversal
    with open(os.path.join("files", filename), "r", encoding="utf-8") as f:
        content = f.read()

    return jsonify({"filename": filename, "content": content})


@app.route("/ping")
def ping_host():
    host = request.args.get("host", "127.0.0.1")

    # VULNERABILITY: command injection through shell=True
    output = subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
    return jsonify({"host": host, "output": output})


@app.route("/import", methods=["POST"])
def import_profile():
    data = request.get_json(force=True)
    payload = data.get("payload", "")

    # VULNERABILITY: unsafe deserialization of untrusted input
    raw = base64.b64decode(payload)
    obj = pickle.loads(raw)

    return jsonify({"imported_object": str(obj)})


@app.route("/calc")
def calc():
    expression = request.args.get("expr", "1+1")

    # VULNERABILITY: arbitrary code execution through eval
    result = eval(expression)
    return jsonify({"expression": expression, "result": result})


if __name__ == "__main__":
    init_db()
    os.makedirs("files", exist_ok=True)
    with open("files/readme.txt", "w", encoding="utf-8") as f:
        f.write("This is a demo file for the vulnerable download endpoint.\n")

    # VULNERABILITY: debug mode enabled in production-style run
    app.run(host="0.0.0.0", port=5000, debug=True)
