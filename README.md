# 🔐 SecureMessenger

End-to-End Encrypted Chat Application — Ethical Hacking & Cyber Security Project

---

## 🏗️ Architecture

```
secure_messenger/
├── server/
│   ├── server.py          ← TLS server, routing, anti-DoS, anti-replay
│   ├── auth.py            ← HMAC-SHA256 token management
│   └── db.py              ← SQLite database (users, messages)
├── client/
│   ├── client.py          ← PyQt5 GUI client
│   ├── crypto_utils.py    ← AES-256-GCM, RSA-2048, password hashing
│   └── key_manager.py     ← Local RSA key storage (encrypted)
├── shared/
│   ├── data_structures.py ← Custom: MessageQueue, UserRegistry, RateLimiter, CertificateStore
│   └── protocol.py        ← Message serialization (JSON + base64)
├── tests/
│   ├── test_unit.py       ← 25+ unit tests
│   └── test_integration.py← 12+ integration tests
├── certs/
│   └── generate_certs.py  ← Self-signed TLS cert generator
└── requirements.txt
```

---

## 🔐 Security Features

| Feature | Implementation |
|---|---|
| Data in Transit | TLS 1.2+ (ssl module) |
| Data at Rest | SQLite with encrypted blobs |
| E2E Encryption | AES-256-GCM (messages) + RSA-2048 OAEP (key exchange) |
| Authentication | PBKDF2-HMAC-SHA256 (200k iterations) + HMAC-SHA256 tokens |
| Anti-MITM | Certificate pinning (TOFU) + RSA signature verification + fingerprint UI |
| Anti-Replay | Nonce registry + 30-second timestamp window |
| Anti-DoS | Sliding-window rate limiter (20 req/sec per IP) |

---

## ⚙️ Setup & Run

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Generate TLS certificates
```bash
python certs/generate_certs.py
```

### 3. Start the server
```bash
python server/server.py
```

### 4. Start the client (in a new terminal)
```bash
python client/client.py
```

### 5. Register two users in separate windows, then chat!

---

## 🧪 Run Tests
```bash
pytest tests/ -v
```

---

## 📋 Notes
- Keys are stored in `keys/` directory (gitignored)
- Database is at `server/messenger.db` (gitignored)
- For production: replace self-signed certs with CA-signed certificates
