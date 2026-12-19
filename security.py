"""Băm định danh có khóa (HMAC-SHA256), băm mật khẩu (scrypt) và token phiên ký HMAC có phiên bản mật khẩu."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time

from config import TOKEN_TTL_SECONDS, get_data_dir

DATA_DIR = get_data_dir()
TOKEN_TTL = TOKEN_TTL_SECONDS


def _load_secret() -> bytes:
    env = os.getenv("SCAMLENS_SECRET")
    if env:
        return env.encode()
    f = get_data_dir() / "secret.key"
    if not f.exists():
        f.write_text(secrets.token_hex(32))
        try:
            f.chmod(0o600)
        except OSError:
            pass
    return f.read_text().strip().encode()


SECRET = _load_secret()


def hash_identifier(kind: str, value: str) -> str:
    """HMAC có khóa: không thể dò ngược SĐT / email / STK từ cơ sở dữ liệu."""
    return hmac.new(SECRET, f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return salt.hex() + "$" + dk.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split("$")
        dk = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1)
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make_token(user_id: int, role: str, pw_version: int = 1) -> str:
    payload_obj = {
        "uid": user_id,
        "role": role,
        "ver": pw_version,
        "exp": int(time.time()) + TOKEN_TTL,
    }
    payload = _b64(json.dumps(payload_obj, separators=(",", ":")).encode())
    sig = _b64(hmac.new(SECRET, payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{sig}"


def read_token(token: str) -> dict | None:
    try:
        payload, sig = token.split(".")
        good = _b64(hmac.new(SECRET, payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, good):
            return None
        data = json.loads(_unb64(payload))
        return data if data.get("exp", 0) > time.time() else None
    except Exception:
        return None
