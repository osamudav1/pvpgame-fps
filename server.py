#!/usr/bin/env python3
"""Railway runtime for the static game and Telegram Mini App authentication."""
import base64
import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import threading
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
OWNER_TELEGRAM_ID = "1735522859"
ACCESS_FILE = ROOT / "data" / "access-control.json"
ACCESS_LOCK = threading.Lock()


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


def access_config():
    """Read the small owner-controlled access list, defaulting to open access."""
    try:
        with ACCESS_LOCK:
            data = json.loads(ACCESS_FILE.read_text(encoding="utf-8"))
        ids = data.get("approvedIds", []) if isinstance(data, dict) else []
        ids = [str(x) for x in ids if str(x).isdigit()][:20]
        return {"approveAll": bool(data.get("approveAll", True)), "approvedIds": ids}
    except (OSError, ValueError, TypeError):
        return {"approveAll": True, "approvedIds": []}


def save_access_config(approve_all, approved_ids):
    ids = []
    for value in approved_ids:
        value = str(value).strip()
        if value.isdigit() and value not in ids:
            ids.append(value)
    ids = ids[:20]
    payload = {"approveAll": bool(approve_all), "approvedIds": ids}
    ACCESS_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = ACCESS_FILE.with_suffix(".tmp")
    with ACCESS_LOCK:
        temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temporary.replace(ACCESS_FILE)
    return payload


def access_for(user):
    config = access_config()
    owner = bool(user and str(user.get("telegramId", "")) == OWNER_TELEGRAM_ID)
    allowed = bool(owner or config["approveAll"] or (user and str(user.get("telegramId", "")) in config["approvedIds"]))
    return {
        "owner": owner,
        "allowed": allowed,
        "approveAll": config["approveAll"],
        "approvedIds": config["approvedIds"] if owner else [],
    }


def account_response(user):
    user = dict(user) if user else None
    if user:
        user["owner"] = str(user.get("telegramId", "")) == OWNER_TELEGRAM_ID
    return {"user": user, "access": access_for(user), "level": {"level": 1, "xp": 0, "into": 0, "need": 100}, "stats": {}, "recent": []}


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
            return self.send_json(HTTPStatus.OK, account_response(user))
        if path == "/api/owner-access":
            user = read_session(self)
            if not user or not access_for(user)["owner"]:
                return self.send_json(HTTPStatus.FORBIDDEN, {"error": "Owner access required."})
            return self.send_json(HTTPStatus.OK, {"access": access_for(user)})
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
            user["owner"] = str(user.get("telegramId", "")) == OWNER_TELEGRAM_ID
            session = session_value(user)
            cookie = f"rp_tg_session={session}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax"
            return self.send_json(HTTPStatus.OK, account_response(user), [("Set-Cookie", cookie)])
        if path == "/api/owner-access":
            user = read_session(self)
            if not user or not access_for(user)["owner"]:
                return self.send_json(HTTPStatus.FORBIDDEN, {"error": "Owner access required."})
            action = body.get("action")
            current = access_config()
            if action == "toggle-all":
                if current["approveAll"]:
                    saved = save_access_config(False, current["approvedIds"])
                else:
                    saved = save_access_config(True, [])
                return self.send_json(HTTPStatus.OK, {"access": access_for(user)})
            if action == "save-ids":
                if current["approveAll"]:
                    return self.send_json(HTTPStatus.CONFLICT, {"error": "Turn off Approve all before adding approved IDs."})
                values = body.get("approvedIds", [])
                if not isinstance(values, list):
                    return self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Approved IDs must be a list."})
                cleaned = [str(x).strip() for x in values if str(x).strip().isdigit()]
                if len(cleaned) > 20:
                    return self.send_json(HTTPStatus.BAD_REQUEST, {"error": "You can approve up to 20 Telegram IDs."})
                save_access_config(False, cleaned)
                return self.send_json(HTTPStatus.OK, {"access": access_for(user)})
            return self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Unknown owner access action."})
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
