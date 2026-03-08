"""
shared/data_structures.py
Custom data structures for SecureMessenger — no raw built-ins exposed publicly.
"""

import time
import hashlib
from dataclasses import dataclass, field
from typing import Optional


# ─────────────────────────────────────────────
# 1. EncryptedMessage  (value object)
# ─────────────────────────────────────────────
@dataclass
class EncryptedMessage:
    sender: str
    recipient: str
    ciphertext: bytes          # AES-GCM ciphertext
    nonce: bytes               # 12-byte GCM nonce
    tag: bytes                 # 16-byte GCM auth tag
    timestamp: float           # Unix epoch (float)
    signature: bytes           # RSA-PSS signature over (ciphertext+nonce+timestamp)
    session_id: str = ""       # optional session reference

    def is_expired(self, max_age: float = 30.0) -> bool:
        return (time.time() - self.timestamp) > max_age

    def fingerprint(self) -> str:
        h = hashlib.sha256(self.ciphertext + self.nonce).hexdigest()
        return h[:16]


# ─────────────────────────────────────────────
# 2. MessageQueue  (custom FIFO)
# ─────────────────────────────────────────────
class MessageQueue:
    """Thread-unsafe FIFO; callers must hold their own lock if needed."""

    def __init__(self, maxsize: int = 1000):
        self._data: list = []
        self._maxsize = maxsize

    def enqueue(self, msg: EncryptedMessage) -> bool:
        if len(self._data) >= self._maxsize:
            return False
        self._data.append(msg)
        return True

    def dequeue(self) -> Optional[EncryptedMessage]:
        if not self._data:
            return None
        return self._data.pop(0)

    def peek(self) -> Optional[EncryptedMessage]:
        return self._data[0] if self._data else None

    def __len__(self):
        return len(self._data)

    def is_empty(self) -> bool:
        return len(self._data) == 0


# ─────────────────────────────────────────────
# 3. UserRegistry  (custom hash-map wrapper)
# ─────────────────────────────────────────────
class UserRegistry:
    """Maps username → session metadata dict."""

    def __init__(self):
        self._buckets: dict = {}

    def register(self, username: str, data: dict) -> None:
        self._buckets[username] = data

    def get(self, username: str) -> Optional[dict]:
        return self._buckets.get(username)

    def remove(self, username: str) -> bool:
        if username in self._buckets:
            del self._buckets[username]
            return True
        return False

    def exists(self, username: str) -> bool:
        return username in self._buckets

    def all_users(self) -> list:
        return list(self._buckets.keys())

    def update(self, username: str, key: str, value) -> bool:
        if username not in self._buckets:
            return False
        self._buckets[username][key] = value
        return True

    def __len__(self):
        return len(self._buckets)


# ─────────────────────────────────────────────
# 4. RateLimiter  (sliding-window counter)
# ─────────────────────────────────────────────
class RateLimiter:
    """Sliding-window rate limiter keyed by IP address."""

    def __init__(self, max_requests: int = 10, window_seconds: float = 1.0):
        self._max = max_requests
        self._window = window_seconds
        self._records: dict = {}   # ip → [timestamp, ...]

    def is_allowed(self, ip: str) -> bool:
        now = time.time()
        cutoff = now - self._window
        timestamps = self._records.get(ip, [])
        # prune old entries
        timestamps = [t for t in timestamps if t > cutoff]
        if len(timestamps) >= self._max:
            self._records[ip] = timestamps
            return False
        timestamps.append(now)
        self._records[ip] = timestamps
        return True

    def reset(self, ip: str) -> None:
        self._records.pop(ip, None)

    def request_count(self, ip: str) -> int:
        now = time.time()
        cutoff = now - self._window
        return len([t for t in self._records.get(ip, []) if t > cutoff])


# ─────────────────────────────────────────────
# 5. CertificateStore  (TOFU pinning)
# ─────────────────────────────────────────────
class CertificateStore:
    """Trust-On-First-Use certificate fingerprint store."""

    def __init__(self):
        self._pins: dict = {}   # hostname → sha256 fingerprint hex

    def pin(self, hostname: str, fingerprint: str) -> None:
        self._pins[hostname] = fingerprint

    def verify(self, hostname: str, fingerprint: str) -> bool:
        stored = self._pins.get(hostname)
        if stored is None:
            # First time — trust and pin
            self._pins[hostname] = fingerprint
            return True
        return stored == fingerprint

    def is_pinned(self, hostname: str) -> bool:
        return hostname in self._pins

    def remove(self, hostname: str) -> None:
        self._pins.pop(hostname, None)

    def all_pins(self) -> dict:
        return dict(self._pins)
