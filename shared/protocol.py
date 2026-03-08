"""
shared/protocol.py
Message serialization / deserialization over the wire (JSON + base64).
"""

import json
import base64
import time
from shared.data_structures import EncryptedMessage


def _sanitize(obj):
    """Recursively convert bytes -> base64 str so JSON can serialize everything."""
    if isinstance(obj, bytes):
        return base64.b64encode(obj).decode()
    elif isinstance(obj, dict):
        return {k: _sanitize(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [_sanitize(i) for i in obj]
    return obj


def encode_message(msg: EncryptedMessage) -> bytes:
    payload = {
        "sender": msg.sender,
        "recipient": msg.recipient,
        "ciphertext": base64.b64encode(msg.ciphertext).decode(),
        "nonce": base64.b64encode(msg.nonce).decode(),
        "tag": base64.b64encode(msg.tag).decode(),
        "timestamp": msg.timestamp,
        "signature": base64.b64encode(msg.signature).decode(),
        "session_id": msg.session_id,
    }
    return json.dumps(payload).encode("utf-8")


def decode_message(data: bytes) -> EncryptedMessage:
    payload = json.loads(data.decode("utf-8"))
    return EncryptedMessage(
        sender=payload["sender"],
        recipient=payload["recipient"],
        ciphertext=base64.b64decode(payload["ciphertext"]),
        nonce=base64.b64decode(payload["nonce"]),
        tag=base64.b64decode(payload["tag"]),
        timestamp=payload["timestamp"],
        signature=base64.b64decode(payload["signature"]),
        session_id=payload.get("session_id", ""),
    )


def make_command(cmd: str, **kwargs) -> bytes:
    """Build a control command packet. Auto-converts any bytes to base64."""
    payload = {"cmd": cmd, "ts": time.time(), **kwargs}
    return json.dumps(_sanitize(payload)).encode("utf-8")


def parse_command(data: bytes) -> dict:
    return json.loads(data.decode("utf-8"))
