"""Demo microservice module with intentional security flaws for testing CipherLens."""

import hashlib
import os
import pickle
import random
import sqlite3
import subprocess
import requests

# Synthetic demo secrets (NOT real credentials)
JWT_SECRET = "super_hardcoded_jwt_signing_secret_9912"
DATABASE_URL = "postgresql://admin_demo:Tr0ub4dorDemoPass!@db.internal.local:5432/prod_app"

def hash_user_password(raw_password: str) -> str:
    # Weak legacy hash algorithm
    return hashlib.md5(raw_password.encode()).hexdigest()

def generate_session_token() -> str:
    # Predictable non-cryptographic randomness
    session_token = "".join(str(random.randint(0, 9)) for _ in range(16))
    return session_token

def get_user_by_email(conn: sqlite3.Connection, email: str):
    # SQL Injection via f-string
    return conn.execute(f"SELECT id, email, role FROM users WHERE email = '{email}'").fetchone()

def ping_host(hostname: str):
    # OS Command Injection via shell=True
    return subprocess.run(f"ping -c 1 {hostname}", shell=True, capture_output=True)

def load_cached_profile(blob: bytes):
    # Unsafe deserialization
    return pickle.loads(blob)

def fetch_partner_feed(url: str):
    # TLS verification disabled
    return requests.get(url, verify=False, timeout=5)

# Safe line explicitly suppressed by developer:
DEV_LOCAL_HASH = hashlib.sha1(b"ui-cache-key").hexdigest()  # cipherlens-ignore: CL-CRY-001
