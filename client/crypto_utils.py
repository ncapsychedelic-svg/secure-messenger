"""
client/crypto_utils.py
All cryptographic primitives for SecureMessenger.
Uses: cryptography library (pip install cryptography)
"""

import os
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import base64


# ─────────────────────────────────────────────
# RSA Key Generation & Serialization
# ─────────────────────────────────────────────

def generate_rsa_keypair():
    """Generate RSA-2048 key pair. Returns (private_key, public_key)."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    return private_key, private_key.public_key()


def serialize_public_key(public_key: RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


def deserialize_public_key(pem_bytes: bytes) -> RSAPublicKey:
    return serialization.load_pem_public_key(pem_bytes, backend=default_backend())


def serialize_private_key(private_key: RSAPrivateKey, password: bytes = None) -> bytes:
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc
    )


def deserialize_private_key(pem_bytes: bytes, password: bytes = None) -> RSAPrivateKey:
    return serialization.load_pem_private_key(pem_bytes, password=password, backend=default_backend())


def public_key_fingerprint(public_key: RSAPublicKey) -> str:
    """SHA-256 fingerprint of the public key (hex, colon-separated like SSH)."""
    raw = serialize_public_key(public_key)
    digest = hashlib.sha256(raw).hexdigest()
    return ":".join(digest[i:i+2] for i in range(0, 16, 2))


# ─────────────────────────────────────────────
# RSA Encrypt / Decrypt (key exchange only)
# ─────────────────────────────────────────────

def rsa_encrypt(public_key: RSAPublicKey, plaintext: bytes) -> bytes:
    """Encrypt a small payload (e.g., AES session key) with recipient's RSA public key."""
    return public_key.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def rsa_decrypt(private_key: RSAPrivateKey, ciphertext: bytes) -> bytes:
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


# ─────────────────────────────────────────────
# RSA Sign / Verify  (message authenticity)
# ─────────────────────────────────────────────

def rsa_sign(private_key: RSAPrivateKey, data: bytes) -> bytes:
    return private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )


def rsa_verify(public_key: RSAPublicKey, signature: bytes, data: bytes) -> bool:
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False


# ─────────────────────────────────────────────
# AES-256-GCM  (message encryption)
# ─────────────────────────────────────────────

def generate_aes_key() -> bytes:
    """Generate a random 256-bit AES key."""
    return os.urandom(32)


def aes_encrypt(key: bytes, plaintext: bytes) -> tuple:
    """
    Encrypt plaintext with AES-256-GCM.
    Returns (ciphertext, nonce, tag) — all bytes.
    """
    nonce = os.urandom(12)          # 96-bit nonce for GCM
    aesgcm = AESGCM(key)
    # AESGCM.encrypt returns ciphertext || tag (last 16 bytes)
    ct_with_tag = aesgcm.encrypt(nonce, plaintext, None)
    ciphertext = ct_with_tag[:-16]
    tag = ct_with_tag[-16:]
    return ciphertext, nonce, tag


def aes_decrypt(key: bytes, ciphertext: bytes, nonce: bytes, tag: bytes) -> bytes:
    """Decrypt AES-256-GCM. Raises InvalidTag if authentication fails."""
    aesgcm = AESGCM(key)
    ct_with_tag = ciphertext + tag
    return aesgcm.decrypt(nonce, ct_with_tag, None)


# ─────────────────────────────────────────────
# Password hashing  (bcrypt-like via PBKDF2)
# ─────────────────────────────────────────────

def hash_password(password: str) -> tuple:
    """Returns (salt_hex, hash_hex)."""
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=200_000,
        backend=default_backend()
    )
    key = kdf.derive(password.encode())
    return salt.hex(), key.hex()


def verify_password(password: str, salt_hex: str, hash_hex: str) -> bool:
    salt = bytes.fromhex(salt_hex)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=200_000,
        backend=default_backend()
    )
    try:
        kdf.verify(password.encode(), bytes.fromhex(hash_hex))
        return True
    except Exception:
        return False


# ─────────────────────────────────────────────
# Nonce / Replay protection helpers
# ─────────────────────────────────────────────

_seen_nonces: set = set()

def register_nonce(nonce_hex: str) -> bool:
    """Returns False if nonce was already seen (replay detected)."""
    if nonce_hex in _seen_nonces:
        return False
    _seen_nonces.add(nonce_hex)
    return True


def clear_nonce_cache():
    _seen_nonces.clear()
