"""
client/key_manager.py
Manages local RSA key storage for the client.
Keys are stored encrypted on disk using a passphrase.
"""

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from client.crypto_utils import (
    generate_rsa_keypair, serialize_private_key, serialize_public_key,
    deserialize_private_key, public_key_fingerprint
)

KEYS_DIR = os.path.join(os.path.dirname(__file__), "../keys")


def _key_path(username: str, kind: str) -> str:
    os.makedirs(KEYS_DIR, exist_ok=True)
    return os.path.join(KEYS_DIR, f"{username}_{kind}.pem")


def has_keys(username: str) -> bool:
    return os.path.exists(_key_path(username, "private")) and \
           os.path.exists(_key_path(username, "public"))


def generate_and_save_keys(username: str, passphrase: str):
    """Generate RSA keypair and save to disk. Returns public key PEM string."""
    priv, pub = generate_rsa_keypair()
    priv_pem = serialize_private_key(priv, passphrase.encode())
    pub_pem  = serialize_public_key(pub)
    with open(_key_path(username, "private"), "wb") as f:
        f.write(priv_pem)
    with open(_key_path(username, "public"), "wb") as f:
        f.write(pub_pem)
    return pub_pem.decode()


def load_private_key(username: str, passphrase: str):
    with open(_key_path(username, "private"), "rb") as f:
        return deserialize_private_key(f.read(), passphrase.encode())


def load_public_key_pem(username: str) -> str:
    with open(_key_path(username, "public"), "rb") as f:
        return f.read().decode()


def get_fingerprint(username: str) -> str:
    from client.crypto_utils import deserialize_public_key
    with open(_key_path(username, "public"), "rb") as f:
        pub = deserialize_public_key(f.read())
    return public_key_fingerprint(pub)
