"""
server/server.py
SecureMessenger Server — TLS socket server with rate limiting and replay protection.
Run: python server/server.py
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import socket
import ssl
import threading
import json
import time
import base64

from server.db import init_db, register_user, authenticate_user, get_public_key, store_message, get_pending_messages, list_users
from server.auth import create_token, verify_token
from shared.data_structures import UserRegistry, RateLimiter, MessageQueue
from shared.protocol import parse_command, make_command

HOST = "127.0.0.1"
PORT = 9999
CERTFILE = os.path.join(os.path.dirname(__file__), "../certs/server.crt")
KEYFILE  = os.path.join(os.path.dirname(__file__), "../certs/server.key")

# Global state
active_users  = UserRegistry()
rate_limiter  = RateLimiter(max_requests=20, window_seconds=1.0)
seen_nonces   = set()
nonce_lock    = threading.Lock()


def check_replay(nonce_hex: str, timestamp: float) -> bool:
    """Returns True if message is fresh and nonce is new."""
    if abs(time.time() - timestamp) > 30:
        return False   # stale timestamp
    with nonce_lock:
        if nonce_hex in seen_nonces:
            return False
        seen_nonces.add(nonce_hex)
    return True


def handle_client(conn: ssl.SSLSocket, addr):
    ip = addr[0]
    print(f"[SERVER] Connection from {ip}")
    token = None
    username = None

    try:
        while True:
            raw = conn.recv(65536)
            if not raw:
                break

            # DoS / Rate limit check
            if not rate_limiter.is_allowed(ip):
                conn.sendall(make_command("error", reason="rate_limited"))
                continue

            try:
                pkt = parse_command(raw)
            except Exception:
                conn.sendall(make_command("error", reason="bad_packet"))
                continue

            cmd = pkt.get("cmd")

            # ── REGISTER ──────────────────────────────
            if cmd == "register":
                ok = register_user(pkt["username"], pkt["password"], pkt["public_key"])
                if ok:
                    conn.sendall(make_command("register_ok"))
                else:
                    conn.sendall(make_command("error", reason="username_taken"))

            # ── LOGIN ──────────────────────────────────
            elif cmd == "login":
                if authenticate_user(pkt["username"], pkt["password"]):
                    token = create_token(pkt["username"])
                    username = pkt["username"]
                    active_users.register(username, {"ip": ip, "token": token, "conn": conn})
                    conn.sendall(make_command("login_ok", token=token))
                    print(f"[SERVER] {username} logged in.")
                else:
                    conn.sendall(make_command("error", reason="invalid_credentials"))

            # ── GET PUBLIC KEY ─────────────────────────
            elif cmd == "get_pubkey":
                u = verify_token(pkt.get("token", ""))
                if not u:
                    conn.sendall(make_command("error", reason="unauthorized")); continue
                pk = get_public_key(pkt["target"])
                if pk:
                    conn.sendall(make_command("pubkey_ok", public_key=pk, target=pkt["target"]))
                else:
                    conn.sendall(make_command("error", reason="user_not_found"))

            # ── LIST USERS ─────────────────────────────
            elif cmd == "list_users":
                u = verify_token(pkt.get("token", ""))
                if not u:
                    conn.sendall(make_command("error", reason="unauthorized")); continue
                users = list_users()
                conn.sendall(make_command("users_ok", users=users))

            # ── SEND MESSAGE ───────────────────────────
            elif cmd == "send_message":
                u = verify_token(pkt.get("token", ""))
                if not u:
                    conn.sendall(make_command("error", reason="unauthorized")); continue

                nonce_hex = pkt.get("nonce", "")
                ts = pkt.get("timestamp", 0)

                # Anti-replay check
                if not check_replay(nonce_hex, ts):
                    conn.sendall(make_command("error", reason="replay_detected"))
                    continue

                store_message(
                    sender      = pkt["sender"],
                    recipient   = pkt["recipient"],
                    ciphertext  = base64.b64decode(pkt["ciphertext"]),
                    nonce       = base64.b64decode(pkt["nonce_bytes"]),
                    tag         = base64.b64decode(pkt["tag"]),
                    signature   = base64.b64decode(pkt["signature"]),
                    enc_aes_key = base64.b64decode(pkt["enc_aes_key"]),
                    timestamp   = ts
                )
                # Deliver in real-time if recipient is online
                if active_users.exists(pkt["recipient"]):
                    try:
                        rc = active_users.get(pkt["recipient"])["conn"]
                        rc.sendall(make_command("incoming_message", **{
                            k: pkt[k] for k in ["sender","recipient","ciphertext","nonce_bytes","tag","signature","timestamp","enc_aes_key"]
                        }))
                    except Exception:
                        pass
                conn.sendall(make_command("message_sent"))

            # ── FETCH PENDING ──────────────────────────
            elif cmd == "fetch_messages":
                u = verify_token(pkt.get("token", ""))
                if not u:
                    conn.sendall(make_command("error", reason="unauthorized")); continue
                msgs = get_pending_messages(u)
                conn.sendall(make_command("messages_ok", messages=msgs))

            # ── LOGOUT / UNKNOWN ───────────────────────
            elif cmd == "logout":
                if username:
                    active_users.remove(username)
                break
            else:
                conn.sendall(make_command("error", reason="unknown_command"))

    except (ConnectionResetError, ssl.SSLError, OSError) as e:
        print(f"[SERVER] Client {ip} disconnected: {e}")
    finally:
        if username:
            active_users.remove(username)
        conn.close()
        print(f"[SERVER] Connection closed: {ip}")


def run_server():
    init_db()

    # Check certs
    if not os.path.exists(CERTFILE) or not os.path.exists(KEYFILE):
        print("[SERVER] TLS certs not found. Run: python certs/generate_certs.py")
        sys.exit(1)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERTFILE, KEYFILE)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((HOST, PORT))
        sock.listen(50)
        print(f"[SERVER] SecureMessenger listening on {HOST}:{PORT} (TLS)")

        with ctx.wrap_socket(sock, server_side=True) as tls_sock:
            while True:
                try:
                    conn, addr = tls_sock.accept()
                    t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
                    t.start()
                except KeyboardInterrupt:
                    print("\n[SERVER] Shutting down.")
                    break


if __name__ == "__main__":
    run_server()
