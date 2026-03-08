"""
tests/test_integration.py
Integration tests for SecureMessenger — run with: pytest tests/test_integration.py -v
Tests the full flow: register → login → send/receive message → logout
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
import threading
import time
import tempfile

from server.db import init_db, register_user, authenticate_user, get_public_key, store_message, get_pending_messages, DB_PATH
from server.auth import create_token, verify_token
from client.crypto_utils import (
    generate_rsa_keypair, rsa_encrypt, rsa_decrypt,
    aes_encrypt, aes_decrypt, generate_aes_key, rsa_sign, rsa_verify,
    serialize_public_key, deserialize_public_key, hash_password, verify_password
)
from shared.data_structures import RateLimiter, UserRegistry, MessageQueue, CertificateStore, EncryptedMessage
from shared.protocol import encode_message, decode_message, make_command, parse_command


# ─── DB Setup / Teardown ──────────────────────────────

@pytest.fixture(autouse=True)
def fresh_db(tmp_path, monkeypatch):
    """Use a temporary DB for each test."""
    import server.db as db_module
    tmp_db = str(tmp_path / "test.db")
    monkeypatch.setattr(db_module, "DB_PATH", tmp_db)
    db_module.init_db()
    yield
    if os.path.exists(tmp_db):
        os.remove(tmp_db)


# ─── Full Login Flow ──────────────────────────────────

def test_full_registration_flow():
    """Register a user and verify they can be authenticated."""
    priv, pub = generate_rsa_keypair()
    pub_pem = serialize_public_key(pub).decode()
    ok = register_user("alice", "Password123!", pub_pem)
    assert ok is True
    # Duplicate registration should fail
    ok2 = register_user("alice", "Password123!", pub_pem)
    assert ok2 is False


def test_full_login_flow():
    priv, pub = generate_rsa_keypair()
    pub_pem = serialize_public_key(pub).decode()
    register_user("bob", "SecurePass99!", pub_pem)
    assert authenticate_user("bob", "SecurePass99!") is True
    assert authenticate_user("bob", "WrongPass") is False
    assert authenticate_user("nonexistent", "pass") is False


def test_public_key_retrieval():
    priv, pub = generate_rsa_keypair()
    pub_pem = serialize_public_key(pub).decode()
    register_user("charlie", "pass123", pub_pem)
    retrieved = get_public_key("charlie")
    assert retrieved == pub_pem


# ─── Token Flow ───────────────────────────────────────

def test_token_create_and_verify():
    token = create_token("alice")
    assert verify_token(token) == "alice"


def test_token_tampered_fails():
    token = create_token("alice")
    parts = token.split(".")
    tampered = parts[0] + "X." + parts[1]
    assert verify_token(tampered) is None


def test_token_expired_fails():
    import server.auth as auth_mod
    original_ttl = auth_mod.TOKEN_TTL
    auth_mod.TOKEN_TTL = -1   # Already expired
    token = create_token("alice")
    auth_mod.TOKEN_TTL = original_ttl
    assert verify_token(token) is None


# ─── End-to-End Message Encryption ───────────────────

def test_end_to_end_message_send_receive():
    """Simulate Alice sending an encrypted message to Bob."""
    alice_priv, alice_pub = generate_rsa_keypair()
    bob_priv,   bob_pub   = generate_rsa_keypair()

    # Register both
    register_user("alice", "pass", serialize_public_key(alice_pub).decode())
    register_user("bob",   "pass", serialize_public_key(bob_pub).decode())

    # Alice encrypts a message for Bob
    plaintext = b"Hello Bob, this is secret!"
    aes_key = generate_aes_key()
    ct, nonce, tag = aes_encrypt(aes_key, plaintext)
    enc_aes_key = rsa_encrypt(bob_pub, aes_key)
    signature = rsa_sign(alice_priv, ct + nonce)

    # Store in DB
    store_message("alice", "bob", ct, nonce, tag, enc_aes_key, signature, time.time())

    # Bob fetches and decrypts
    msgs = get_pending_messages("bob")
    assert len(msgs) == 1
    msg = msgs[0]

    import base64
    recovered_aes = rsa_decrypt(bob_priv, enc_aes_key)
    ct_bytes  = base64.b64decode(msg["ciphertext"]) if isinstance(msg["ciphertext"], str) else msg["ciphertext"]
    nonce_bytes = base64.b64decode(msg["nonce_bytes"]) if isinstance(msg["nonce_bytes"], str) else msg["nonce_bytes"]
    tag_bytes = base64.b64decode(msg["tag"]) if isinstance(msg["tag"], str) else msg["tag"]
    recovered_pt = aes_decrypt(recovered_aes, ct_bytes, nonce_bytes, tag_bytes)
    assert recovered_pt == plaintext
    assert recovered_pt == plaintext


# ─── MITM Detection ───────────────────────────────────

def test_mitm_detection_via_signature():
    """If a MITM tampers with the ciphertext, RSA signature verification must fail."""
    priv, pub = generate_rsa_keypair()
    ct, nonce, tag = aes_encrypt(generate_aes_key(), b"message")
    sig = rsa_sign(priv, ct + nonce)
    # Tamper with ciphertext (MITM)
    tampered_ct = bytes([ct[0] ^ 0xFF]) + ct[1:]
    assert rsa_verify(pub, sig, tampered_ct + nonce) is False


def test_certificate_pinning_detects_mitm():
    """TOFU store should reject a changed certificate fingerprint."""
    store = CertificateStore()
    store.verify("server.local", "legitimate_fp")
    assert store.verify("server.local", "attacker_fp") is False


# ─── Protocol Serialization ──────────────────────────

def test_message_encode_decode_roundtrip():
    priv, pub = generate_rsa_keypair()
    ct, nonce, tag = aes_encrypt(generate_aes_key(), b"roundtrip test")
    sig = rsa_sign(priv, ct)
    original = EncryptedMessage("alice", "bob", ct, nonce, tag, time.time(), sig, "sess_001")
    encoded = encode_message(original)
    decoded = decode_message(encoded)
    assert decoded.sender == original.sender
    assert decoded.ciphertext == original.ciphertext
    assert decoded.nonce == original.nonce


def test_command_encode_decode():
    pkt = make_command("login", username="alice", password="pass")
    parsed = parse_command(pkt)
    assert parsed["cmd"] == "login"
    assert parsed["username"] == "alice"


# ─── Replay / DoS Protection ─────────────────────────

def test_rate_limiter_blocks_dos():
    """Simulate a DoS: 100 rapid requests from same IP should be blocked."""
    rl = RateLimiter(max_requests=10, window_seconds=1.0)
    allowed = sum(1 for _ in range(100) if rl.is_allowed("attacker_ip"))
    assert allowed == 10


def test_pending_messages_marked_delivered():
    """Fetched messages should not be returned twice (no replay via DB)."""
    priv, pub = generate_rsa_keypair()
    register_user("dave", "pass", serialize_public_key(pub).decode())
    ct, nonce, tag = aes_encrypt(generate_aes_key(), b"once only")
    sig = rsa_sign(priv, ct)
    enc_key = rsa_encrypt(pub, generate_aes_key())
    store_message("eve", "dave", ct, nonce, tag, enc_key, sig, time.time())
    first_fetch  = get_pending_messages("dave")
    second_fetch = get_pending_messages("dave")
    assert len(first_fetch)  == 1
    assert len(second_fetch) == 0   # already delivered


# ─── UserRegistry Concurrency ─────────────────────────

def test_user_registry_concurrent_access():
    """Multiple threads registering users — no crashes."""
    reg = UserRegistry()
    def add_user(n):
        reg.register(f"user{n}", {"ip": "127.0.0.1"})
    threads = [threading.Thread(target=add_user, args=(i,)) for i in range(50)]
    for t in threads: t.start()
    for t in threads: t.join()
    assert len(reg) == 50
