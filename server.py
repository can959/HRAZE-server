import os
import sqlite3
import hashlib
import secrets
from flask import Flask, request
from flask_socketio import SocketIO, emit, join_room

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "hraze.db")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("HRAZE_SECRET", secrets.token_hex(32))
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

online = {}
failed_logins = {}

def db_connect():
    return sqlite3.connect(DB_PATH, timeout=10)

def setup_database():
    with db_connect() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

def hash_password(password, salt_hex):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"),
        bytes.fromhex(salt_hex), 250000
    ).hex()

def valid_username(username):
    return (
        3 <= len(username) <= 20
        and username.replace("_", "").isalnum()
    )

@socketio.on("register")
def register(data):
    if not isinstance(data, dict):
        return {"ok": False, "error": "Geçersiz istek."}

    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    if not valid_username(username):
        return {"ok": False, "error": "Kullanıcı adı 3-20 karakter olmalı; harf, sayı ve _ kullan."}
    if not 8 <= len(password) <= 100:
        return {"ok": False, "error": "Şifre 8-100 karakter arasında olmalı."}

    salt = secrets.token_bytes(16).hex()
    password_hash = hash_password(password, salt)

    try:
        with db_connect() as db:
            db.execute(
                "INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)",
                (username, password_hash, salt)
            )
        return {"ok": True}
    except sqlite3.IntegrityError:
        return {"ok": False, "error": "Bu kullanıcı adı zaten kullanılıyor."}

@socketio.on("login")
def login(data):
    if not isinstance(data, dict):
        return {"ok": False, "error": "Geçersiz istek."}

    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    with db_connect() as db:
        user = db.execute(
            "SELECT password_hash, salt FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if not user or not secrets.compare_digest(
            user[0], hash_password(password, user[1])
        ):
            return {"ok": False, "error": "Kullanıcı adı veya şifre hatalı."}

        history = db.execute(
            "SELECT username, message, created_at FROM messages ORDER BY id DESC LIMIT 50"
        ).fetchall()

    online[request.sid] = username
    join_room("hraze_general")
    emit("online_users", sorted(set(online.values())), room="hraze_general")

    return {
        "ok": True,
        "username": username,
        "history": [
            {"username": u, "message": m, "time": t}
            for u, m, t in reversed(history)
        ]
    }

@socketio.on("send_message")
def send_message(data):
    username = online.get(request.sid)
    if not username:
        return {"ok": False, "error": "Önce giriş yapmalısın."}
    if not isinstance(data, dict):
        return {"ok": False, "error": "Geçersiz mesaj."}

    message = str(data.get("message", "")).strip()
    if not message or len(message) > 1000:
        return {"ok": False, "error": "Mesaj 1-1000 karakter olmalı."}

    with db_connect() as db:
        db.execute(
            "INSERT INTO messages (username, message) VALUES (?, ?)",
            (username, message)
        )

    emit("new_message", {"username": username, "message": message},
         room="hraze_general")
    return {"ok": True}

@socketio.on("disconnect")
def disconnected():
    online.pop(request.sid, None)
    emit("online_users", sorted(set(online.values())), room="hraze_general")

if __name__ == "__main__":
    setup_database()
    print("HRAZE sunucusu http://127.0.0.1:5000 adresinde çalışıyor.")
    print("Durdurmak için CTRL+C.")
    socketio.run(
        app,
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "5000")),
        allow_unsafe_werkzeug=True
    )
