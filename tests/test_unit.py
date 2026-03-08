"""
tests/test_unit.py
Unit tests for SecureMessenger — run with: pytest tests/test_unit.py -v
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import time
import pytest

from client.crypto_utils import (
    generate_rsa_keypair, rsa_encrypt, rsa_decrypt, rsa_sign, rsa_verify,
    aes_encrypt, aes_decrypt, generate_aes_key, hash_password, verify_password,
    serialize_public_key, deserialize_public_key, public_key_fingerprint,
    register_nonce, clear_nonce_cache
)
from shared.data_structures import (
    MessageQueue, UserRegistry, RateLimiter, CertificateStore, EncryptedMessage
)


# ─── AES ──────────────────────────────────────────────

def test_aes_encrypt_decrypt():
    key = generate_aes_key()
    plaintext = b"Hello, SecureWorld!"
    ct, nonce, tag = aes_encrypt(key, plaintext)
    result = aes_decrypt(key, ct, nonce, tag)
    assert result == plaintext


def test_aes_wrong_key_fails():
    key1 = generate_aes_key()
    key2 = generate_aes_key()
    ct, nonce, tag = aes_encrypt(key1, b"secret")
    with pytest.raises(Exception):
        aes_decrypt(key2, ct, nonce, tag)


def test_aes_tampered_ciphertext_fails():
    key = generate_aes_key()
    ct, nonce, tag = aes_encrypt(key, b"secret")
    tampered = bytes([ct[0] ^ 0xFF]) + ct[1:]
    with pytest.raises(Exception):
        aes_decrypt(key, tampered, nonce, tag)


# ─── RSA ──────────────────────────────────────────────

def test_rsa_key_generation():
    priv, pub = generate_rsa_keypair()
    assert priv is not None
    assert pub is not None


def test_rsa_encrypt_decrypt():
    priv, pub = generate_rsa_keypair()
    msg = b"AES-key-bytes-32!"
    ct = rsa_encrypt(pub, msg)
    pt = rsa_decrypt(priv, ct)
    assert pt == msg


def test_rsa_sign_verify():
    priv, pub = generate_rsa_keypair()
    data = b"authenticate this"
    sig = rsa_sign(priv, data)
    assert rsa_verify(pub, sig, data) is True


def test_rsa_verify_wrong_data_fails():
    priv, pub = generate_rsa_keypair()
    sig = rsa_sign(priv, b"original")
    assert rsa_verify(pub, sig, b"tampered") is False


def test_public_key_fingerprint():
    _, pub = generate_rsa_keypair()
    fp = public_key_fingerprint(pub)
    assert len(fp) == 23  # 8 bytes hex with colons


# ─── Password Hashing ─────────────────────────────────

def test_password_hashing_correct():
    salt, h = hash_password("MyP@ssw0rd!")
    assert verify_password("MyP@ssw0rd!", salt, h) is True


def test_password_hashing_wrong_password():
    salt, h = hash_password("correct_password")
    assert verify_password("wrong_password", salt, h) is False


def test_different_passwords_different_hashes():
    s1, h1 = hash_password("pass1")
    s2, h2 = hash_password("pass2")
    assert h1 != h2


# ─── Replay Attack Prevention ─────────────────────────

def test_replay_attack_rejection():
    clear_nonce_cache()
    nonce = "abc123nonce"
    assert register_nonce(nonce) is True   # first time — allow
    assert register_nonce(nonce) is False  # replay — reject


def test_unique_nonces_allowed():
    clear_nonce_cache()
    assert register_nonce("nonce_001") is True
    assert register_nonce("nonce_002") is True
    assert register_nonce("nonce_003") is True


# ─── MessageQueue ─────────────────────────────────────

def _dummy_msg(sender="alice", recipient="bob"):
    ct, nonce, tag = aes_encrypt(generate_aes_key(), b"test")
    priv, _ = generate_rsa_keypair()
    sig = rsa_sign(priv, ct)
    return EncryptedMessage(sender, recipient, ct, nonce, tag, time.time(), sig)


def test_message_queue_enqueue_dequeue():
    q = MessageQueue()
    msg = _dummy_msg()
    assert q.enqueue(msg) is True
    result = q.dequeue()
    assert result is not None
    assert result.sender == "alice"


def test_message_queue_empty():
    q = MessageQueue()
    assert q.is_empty() is True
    assert q.dequeue() is None


def test_message_queue_maxsize():
    q = MessageQueue(maxsize=2)
    assert q.enqueue(_dummy_msg()) is True
    assert q.enqueue(_dummy_msg()) is True
    assert q.enqueue(_dummy_msg()) is False  # full


def test_message_queue_len():
    q = MessageQueue()
    q.enqueue(_dummy_msg())
    q.enqueue(_dummy_msg())
    assert len(q) == 2


# ─── RateLimiter ──────────────────────────────────────

def test_rate_limiter_allows_requests():
    rl = RateLimiter(max_requests=5, window_seconds=1.0)
    for _ in range(5):
        assert rl.is_allowed("192.168.1.1") is True


def test_rate_limiter_blocks_excess():
    rl = RateLimiter(max_requests=3, window_seconds=1.0)
    for _ in range(3):
        rl.is_allowed("10.0.0.1")
    assert rl.is_allowed("10.0.0.1") is False


def test_rate_limiter_different_ips():
    rl = RateLimiter(max_requests=1, window_seconds=1.0)
    assert rl.is_allowed("1.1.1.1") is True
    assert rl.is_allowed("2.2.2.2") is True  # different IP — separate counter


# ─── UserRegistry ─────────────────────────────────────

def test_user_registry_register_and_get():
    reg = UserRegistry()
    reg.register("alice", {"ip": "127.0.0.1", "token": "abc"})
    assert reg.exists("alice") is True
    assert reg.get("alice")["ip"] == "127.0.0.1"


def test_user_registry_remove():
    reg = UserRegistry()
    reg.register("bob", {})
    assert reg.remove("bob") is True
    assert reg.exists("bob") is False


def test_user_registry_update():
    reg = UserRegistry()
    reg.register("charlie", {"status": "online"})
    reg.update("charlie", "status", "away")
    assert reg.get("charlie")["status"] == "away"


# ─── CertificateStore ─────────────────────────────────

def test_certificate_store_tofu():
    cs = CertificateStore()
    assert cs.verify("server.local", "aabbccdd") is True  # first time — trust
    assert cs.verify("server.local", "aabbccdd") is True  # same fingerprint — ok
    assert cs.verify("server.local", "11223344") is False  # changed — MITM alert!


def test_certificate_store_pin_and_remove():
    cs = CertificateStore()
    cs.pin("host.local", "fp123")
    assert cs.is_pinned("host.local") is True
    cs.remove("host.local")
    assert cs.is_pinned("host.local") is False


# ─── EncryptedMessage ─────────────────────────────────

def test_encrypted_message_expiry():
    key = generate_aes_key()
    priv, _ = generate_rsa_keypair()
    ct, nonce, tag = aes_encrypt(key, b"old message")
    sig = rsa_sign(priv, ct)
    msg = EncryptedMessage("a", "b", ct, nonce, tag, time.time() - 60, sig)
    assert msg.is_expired(max_age=30) is True


def test_encrypted_message_not_expired():
    key = generate_aes_key()
    priv, _ = generate_rsa_keypair()
    ct, nonce, tag = aes_encrypt(key, b"fresh message")
    sig = rsa_sign(priv, ct)
    msg = EncryptedMessage("a", "b", ct, nonce, tag, time.time(), sig)
    assert msg.is_expired(max_age=30) is False
