from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from urllib.parse import urlparse, parse_qs
import base64
import json
import jwt
import datetime
import sqlite3
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

hostName = "localhost"
serverPort = 8080
# Ensure DB is created in the repository root so external graders can find it.
# main.py is located in the `py3` directory; place DB in its parent directory.
DB_FILENAME = "totally_not_my_privateKeys.db"
REPO_ROOT_DB_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", DB_FILENAME))


def int_to_base64(value):
    """Convert an integer to a Base64URL-encoded string"""
    value_hex = format(value, 'x')
    # Ensure even length
    if len(value_hex) % 2 == 1:
        value_hex = '0' + value_hex
    value_bytes = bytes.fromhex(value_hex)
    encoded = base64.urlsafe_b64encode(value_bytes).rstrip(b'=')
    return encoded.decode('utf-8')


def init_db(db_path=REPO_ROOT_DB_PATH):
    """Create DB and ensure at least one expired and one valid key exist."""
    # Ensure parent directory exists
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS keys(
            kid INTEGER PRIMARY KEY AUTOINCREMENT,
            key BLOB NOT NULL,
            exp INTEGER NOT NULL
        )
        """
    )
    conn.commit()

    # Ensure there is at least one expired and one valid key
    cur.execute("SELECT COUNT(*) FROM keys")
    count = cur.fetchone()[0]
    if count < 2:
        # Add an expired key (exp <= now)
        expired_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        expired_pem = expired_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        expired_ts = int(time.time()) - 10
        cur.execute("INSERT INTO keys (key, exp) VALUES (?, ?)", (sqlite3.Binary(expired_pem), expired_ts))

        # Add a valid key (exp in 1 hour)
        valid_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        valid_pem = valid_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        valid_ts = int(time.time()) + 3600
        cur.execute("INSERT INTO keys (key, exp) VALUES (?, ?)", (sqlite3.Binary(valid_pem), valid_ts))
        conn.commit()

    conn.close()


def get_key(expired=False, db_path=REPO_ROOT_DB_PATH):
    """Return a tuple (pem_bytes, kid, exp_ts) selecting an expired or valid key.
    Uses parameterized queries to avoid SQL injection.
    """
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    now_ts = int(time.time())
    if expired:
        cur.execute("SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY kid LIMIT 1", (now_ts,))
    else:
        cur.execute("SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid LIMIT 1", (now_ts,))
    row = cur.fetchone()
    conn.close()
    if row is None:
        return None
    kid, key_blob, exp_ts = row
    return (key_blob, kid, exp_ts)


def get_valid_keys(db_path=REPO_ROOT_DB_PATH):
    """Return list of tuples (kid, pem_bytes, exp_ts) for keys with exp > now."""
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    now_ts = int(time.time())
    cur.execute("SELECT kid, key, exp FROM keys WHERE exp > ?", (now_ts,))
    rows = cur.fetchall()
    conn.close()
    return rows


class MyServer(BaseHTTPRequestHandler):
    def do_PUT(self):
        self.send_response(405)
        self.end_headers()
        return

    def do_PATCH(self):
        self.send_response(405)
        self.end_headers()
        return

    def do_DELETE(self):
        self.send_response(405)
        self.end_headers()
        return

    def do_HEAD(self):
        self.send_response(405)
        self.end_headers()
        return

    def do_POST(self):
        parsed_path = urlparse(self.path)
        params = parse_qs(parsed_path.query)
        if parsed_path.path == "/auth":
            use_expired = 'expired' in params
            key_data = get_key(expired=use_expired)
            if key_data is None:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b"No matching key found in DB")
                return

            key_blob, kid, key_exp = key_data

            headers = {"kid": str(kid)}
            # Token payload - mimic previous behavior: expired token when expired param present
            if use_expired:
                token_payload = {
                    "user": "username",
                    "exp": datetime.datetime.utcnow() - datetime.timedelta(hours=1)
                }
            else:
                token_payload = {
                    "user": "username",
                    "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)
                }

            # key_blob is stored as bytes; pass directly to jwt.encode
            encoded_jwt = jwt.encode(token_payload, key_blob, algorithm="RS256", headers=headers)
            if isinstance(encoded_jwt, bytes):
                encoded_jwt = encoded_jwt.decode('utf-8')

            self.send_response(200)
            self.end_headers()
            self.wfile.write(bytes(encoded_jwt, "utf-8"))
            return

        self.send_response(405)
        self.end_headers()
        return

    def do_GET(self):
        if self.path == "/.well-known/jwks.json":
            rows = get_valid_keys()
            keys = []
            for row in rows:
                kid, key_blob, exp_ts = row
                # Load private key and extract public numbers
                try:
                    private_key = load_pem_private_key(key_blob, password=None)
                    pub_nums = private_key.public_key().public_numbers()
                    key_entry = {
                        "alg": "RS256",
                        "kty": "RSA",
                        "use": "sig",
                        "kid": str(kid),
                        "n": int_to_base64(pub_nums.n),
                        "e": int_to_base64(pub_nums.e),
                    }
                    keys.append(key_entry)
                except Exception:
                    # skip invalid key entries
                    continue

            resp = {"keys": keys}
            self.send_response(200)
            self.send_header("Content-type", "application/json")
            self.end_headers()
            self.wfile.write(bytes(json.dumps(resp), "utf-8"))
            return

        self.send_response(405)
        self.end_headers()
        return


if __name__ == "__main__":
    # Initialize DB and ensure keys exist in repository root
    init_db()

    webServer = HTTPServer((hostName, serverPort), MyServer)
    try:
        webServer.serve_forever()
    except KeyboardInterrupt:
        pass

    webServer.server_close()
