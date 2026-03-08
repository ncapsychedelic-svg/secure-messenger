"""
certs/generate_certs.py
Generates self-signed TLS certificate with Subject Alternative Name for 127.0.0.1
Run: python certs/generate_certs.py
"""

import subprocess
import os
import tempfile

CERT_DIR  = os.path.dirname(os.path.abspath(__file__))
CERT_FILE = os.path.join(CERT_DIR, "server.crt")
KEY_FILE  = os.path.join(CERT_DIR, "server.key")

# OpenSSL config with SAN for 127.0.0.1
OPENSSL_CNF = """
[req]
default_bits       = 2048
prompt             = no
default_md         = sha256
distinguished_name = dn
x509_extensions    = v3_req

[dn]
CN = localhost
O  = SecureMessenger
C  = GB

[v3_req]
subjectAltName = @alt_names
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment

[alt_names]
IP.1 = 127.0.0.1
DNS.1 = localhost
"""

def generate():
    print("[CERTS] Generating self-signed TLS certificate with SAN for 127.0.0.1...")

    with tempfile.NamedTemporaryFile(mode="w", suffix=".cnf", delete=False) as f:
        f.write(OPENSSL_CNF)
        cnf_path = f.name

    try:
        cmd = [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", KEY_FILE,
            "-out",    CERT_FILE,
            "-days",   "365",
            "-nodes",
            "-config", cnf_path,
            "-extensions", "v3_req"
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            print(f"[CERTS] ✅ Certificate: {CERT_FILE}")
            print(f"[CERTS] ✅ Private key:  {KEY_FILE}")
            print("[CERTS] ✅ SAN includes:  IP:127.0.0.1 and DNS:localhost")
        else:
            print(f"[CERTS] ❌ Error:\n{result.stderr}")
            print("[CERTS] Make sure openssl is installed: sudo apt install openssl")
    finally:
        os.remove(cnf_path)

if __name__ == "__main__":
    generate()
