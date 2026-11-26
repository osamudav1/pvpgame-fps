#!/usr/bin/env python3
"""Railway runtime for the static game and Telegram Mini App authentication."""
import base64
import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
SESSION_SECRET = os.environ.get("SESSION_SECRET", "").strip() or secrets.token_urlsafe(32)
PORT = int(os.environ.get("PORT", "3000"))
TELEGRAM_MAX_AGE = int(os.environ.get("TELEGRAM_INIT_DATA_MAX_AGE", "86400"))


def json_bytes(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def sign(value):
    return hmac.new(SESSION_SECRET.encode(), value.encode(), hashlib.sha256).hexdigest()


def session_value(user):
    payload = base64.urlsafe_b64encode(json_bytes({"u": user, "iat": int(time.time())})).decode().rstrip("=")
    return payload + "." + sign(payload)


def read_session(handler):
    raw = handler.headers.get("Cookie", "")
    cookie = SimpleCookie()
    try:
        cookie.load(raw)
        value = cookie.get("rp_tg_session")
        if not value:
            return None
        payload, signature = value.value.rsplit(".", 1)
        if not hmac.compare_digest(signature, sign(payload)):
            return None
        decoded = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        data = json.loads(decoded)
        if int(time.time()) - int(data.get("iat", 0)) > 30 * 86400:
            return None
        return data.get("u")
    except Exception:
        return None


def verify_init_data(init_data):
    if not BOT_TOKEN or not isinstance(init_data, str) or not init_data:
        return None, "Telegram authentication is not configured."
    pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    supplied = pairs.pop("hash", "")
    if not supplied:
        return None, "Telegram authentication data is missing."
    try:
        auth_date = int(pairs.get("auth_date", "0"))
    except ValueError:
        return None, "Telegram authentication date is invalid."
    if auth_date <= 0 or int(time.time()) - auth_date > TELEGRAM_MAX_AGE:
        return None, "Telegram authentication data has expired."
    check = "\n".join(f"{key}={pairs[key]}" for key in sorted(pairs))
    secret = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    expected = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, supplied):
        return None, "Telegram authentication data is invalid."
    try:
        tg_user = json.loads(pairs.get("user", "{}"))
        tg_id = int(tg_user["id"])
    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
        return None, "Telegram user data is invalid."
    first = str(tg_user.get("first_name", "")).strip()
    last = str(tg_user.get("last_name", "")).strip()
    display = " ".join(x for x in (first, last) if x).strip() or str(tg_user.get("username", "")).strip() or f"Telegram {tg_id}"
    username = str(tg_user.get("username", "")).strip().lower()
    username = "".join(ch for ch in username if ch.isalnum() or ch == "_")[:16]
    if len(username) < 3:
        username = f"tg_{tg_id}"[:16]
    return {
        "username": username,
        "displayName": display[:40],
        "avatar": 0,
        "hasRecovery": True,
        "telegramId": tg_id,
        "telegramUsername": str(tg_user.get("username", "")),
    }, None


class Handler(BaseHTTPRequestHandler):
    server_version = "pvpgame-fps-railway/1.0"

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)

    def send_json(self, status, value, extra_headers=None):
        body = json_bytes(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for key, val in extra_headers:
                self.send_header(key, val)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/healthz":
            return self.send_json(HTTPStatus.OK, {"ok": True})
        if path == "/api/me":
            user = read_session(self)
            return self.send_json(HTTPStatus.OK, {"user": user, "level": {"level": 1, "xp": 0, "into": 0, "need": 100}, "stats": {}, "recent": []})
        if path.startswith("/api/"):
            return self.send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found."})
        return self.serve_static(path)

    def do_POST(self):
        path = urlparse(self.path).path
        length = min(int(self.headers.get("Content-Length", "0")), 1024 * 1024)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON."})
        if path == "/api/telegram-auth":
            user, error = verify_init_data(body.get("initData", ""))
            if error:
                return self.send_json(HTTPStatus.UNAUTHORIZED, {"error": error})
            session = session_value(user)
            cookie = f"rp_tg_session={session}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax"
            return self.send_json(HTTPStatus.OK, {"user": user, "level": {"level": 1, "xp": 0, "into": 0, "need": 100}, "stats": {}, "recent": []}, [("Set-Cookie", cookie)])
        return self.send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found."})

    def serve_static(self, path):
        relative = "riposte-frontline.html" if path in ("/", "") else path.lstrip("/")
        target = (DIST / relative).resolve()
        if DIST not in target.parents and target != DIST:
            return self.send_error(HTTPStatus.NOT_FOUND)
        if not target.is_file():
            return self.send_error(HTTPStatus.NOT_FOUND)
        content = target.read_bytes()
        content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type + ("; charset=utf-8" if content_type.startswith(("text/", "application/javascript", "application/json")) else ""))
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


if __name__ == "__main__":
    if not BOT_TOKEN:
        print("WARNING: TELEGRAM_BOT_TOKEN is not set; Telegram login will be unavailable.", flush=True)
    print(f"Listening on 0.0.0.0:{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
