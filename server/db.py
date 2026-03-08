"""
server/db.py
SQLite database layer for SecureMessenger server.
Stores users, public keys, and message history.
"""

import sqlite3
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from client.crypto_utils import hash_password, verify_password

DB_PATH = os.path.join(os.path.dirname(__file__), "messenger.db")


def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            username    TEXT PRIMARY KEY,
            salt        TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            public_key  TEXT NOT NULL,
            created_at  REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS messages (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            sender      TEXT NOT NULL,
            recipient   TEXT NOT NULL,
            ciphertext  BLOB NOT NULL,
            nonce       BLOB NOT NULL,
            tag         BLOB NOT NULL,
            signature   BLOB NOT NULL,
            enc_aes_key BLOB NOT NULL,
            timestamp   REAL NOT NULL,
            delivered   INTEGER DEFAULT 0
        );
    """)
    conn.commit()
    conn.close()
    print("[DB] Database initialised.")


def register_user(username: str, password: str, public_key_pem: str) -> bool:
    import time
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT username FROM users WHERE username=?", (username,))
    if c.fetchone():
        conn.close()
        return False   # already exists
    salt, pw_hash = hash_password(password)
    c.execute(
        "INSERT INTO users (username, salt, password_hash, public_key, created_at) VALUES (?,?,?,?,?)",
        (username, salt, pw_hash, public_key_pem, time.time())
    )
    conn.commit()
    conn.close()
    return True


def authenticate_user(username: str, password: str) -> bool:
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT salt, password_hash FROM users WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()
    if not row:
        return False
    return verify_password(password, row["salt"], row["password_hash"])


def get_public_key(username: str) -> str | None:
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT public_key FROM users WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()
    return row["public_key"] if row else None


def store_message(sender, recipient, ciphertext, nonce, tag, signature, enc_aes_key, timestamp):
    conn = get_conn()
    c = conn.cursor()
    c.execute(
        "INSERT INTO messages (sender,recipient,ciphertext,nonce,tag,signature,enc_aes_key,timestamp) VALUES (?,?,?,?,?,?,?,?)",
        (sender, recipient, ciphertext, nonce, tag, signature, enc_aes_key, timestamp)
    )
    conn.commit()
    conn.close()


def get_pending_messages(username: str) -> list:
    import base64
    conn = get_conn()
    c = conn.cursor()
    c.execute(
        "SELECT * FROM messages WHERE recipient=? AND delivered=0 ORDER BY timestamp ASC",
        (username,)
    )
    rows = []
    for r in c.fetchall():
        d = dict(r)
        # Re-encode blobs as base64 strings so JSON can carry them
        d["ciphertext"]  = base64.b64encode(d["ciphertext"]).decode()
        d["nonce_bytes"] = base64.b64encode(d["nonce"]).decode()
        d["tag"]         = base64.b64encode(d["tag"]).decode()
        d["signature"]   = base64.b64encode(d["signature"]).decode()
        d["enc_aes_key"] = base64.b64encode(d["enc_aes_key"]).decode()
        rows.append(d)
    if rows:
        ids = [r["id"] for r in rows]
        c.execute(f"UPDATE messages SET delivered=1 WHERE id IN ({','.join('?'*len(ids))})", ids)
        conn.commit()
    conn.close()
    return rows


def list_users() -> list:
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT username FROM users")
    users = [r["username"] for r in c.fetchall()]
    conn.close()
    return users
