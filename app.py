from __future__ import annotations

import html
import hmac
import os
import secrets
import sqlite3
import time
from dataclasses import dataclass
from hashlib import pbkdf2_hmac, sha256
from http import HTTPStatus
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse
from wsgiref.simple_server import make_server


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("SHOP_DB", BASE_DIR / "shopping.db"))
SESSION_TTL_SECONDS = 60 * 60 * 4
MAX_BODY_BYTES = 1024 * 1024
REPORT_THRESHOLD = 3
INITIAL_BALANCE = 100_000


def now() -> int:
    return int(time.time())


def normalize_username(username: str) -> str:
    username = username.strip().lower()
    if not (3 <= len(username) <= 24):
        raise ValueError("아이디는 3-24자여야 합니다.")
    if not all(c.isalnum() or c in "_-" for c in username):
        raise ValueError("아이디는 영문/숫자/_/-만 사용할 수 있습니다.")
    return username


def require_text(value: str, field: str, max_len: int) -> str:
    value = value.strip()
    if not value:
        raise ValueError(f"{field} 항목은 필수입니다.")
    if len(value) > max_len:
        raise ValueError(f"{field} 항목은 {max_len}자 이하로 입력해야 합니다.")
    return value


def parse_int(value: str, field: str, minimum: int = 0, maximum: int = 10_000_000) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise ValueError(f"{field} 항목은 숫자여야 합니다.") from exc
    if parsed < minimum or parsed > maximum:
        raise ValueError(f"{field} 항목 범위가 올바르지 않습니다.")
    return parsed


def hash_password(password: str, salt: bytes | None = None) -> str:
    if len(password) < 10:
        raise ValueError("비밀번호는 10자 이상이어야 합니다.")
    salt = salt or secrets.token_bytes(16)
    digest = pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 210_000)
    return salt.hex() + ":" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split(":", 1)
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        return False
    candidate = hash_password(password, salt)
    return hmac.compare_digest(candidate, stored)


def escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


class ClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> bool:
        result = super().__exit__(exc_type, exc_value, traceback)
        self.close()
        return result


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, factory=ClosingConnection)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with get_db() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                bio TEXT NOT NULL DEFAULT '',
                is_admin INTEGER NOT NULL DEFAULT 0,
                is_blocked INTEGER NOT NULL DEFAULT 0,
                balance INTEGER NOT NULL DEFAULT 100000,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                seller_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                price INTEGER NOT NULL,
                is_blocked INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (seller_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reporter_id INTEGER NOT NULL,
                target_type TEXT NOT NULL CHECK(target_type IN ('user', 'product')),
                target_id INTEGER NOT NULL,
                reason TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE(reporter_id, target_type, target_id)
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                recipient_id INTEGER,
                body TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (sender_id) REFERENCES users(id),
                FOREIGN KEY (recipient_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS transfers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                recipient_id INTEGER NOT NULL,
                amount INTEGER NOT NULL,
                memo TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (sender_id) REFERENCES users(id),
                FOREIGN KEY (recipient_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                csrf_token TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
            """
        )
        admin = db.execute("SELECT id FROM users WHERE username = ?", ("admin",)).fetchone()
        if admin is None:
            db.execute(
                "INSERT INTO users(username, password_hash, bio, is_admin, balance, created_at) VALUES(?, ?, ?, 1, ?, ?)",
                ("admin", hash_password("AdminPass123!"), "관리자 계정", INITIAL_BALANCE, now()),
            )


@dataclass
class Request:
    method: str
    path: str
    query: dict[str, list[str]]
    form: dict[str, str]
    cookies: SimpleCookie


class App:
    def __call__(self, environ: dict[str, Any], start_response: Any) -> list[bytes]:
        try:
            request = self.build_request(environ)
            status, headers, body = self.route(request)
        except ValueError as exc:
            status, headers, body = self.render(None, "입력 오류", f"<p>{escape(exc)}</p>", HTTPStatus.BAD_REQUEST)
        except Exception:
            status, headers, body = self.render(None, "서버 오류", "<p>요청 처리 중 오류가 발생했습니다.</p>", HTTPStatus.INTERNAL_SERVER_ERROR)
        start_response(f"{status.value} {status.phrase}", headers)
        return [body.encode("utf-8")]

    def build_request(self, environ: dict[str, Any]) -> Request:
        method = environ["REQUEST_METHOD"].upper()
        parsed = urlparse(environ.get("PATH_INFO", "/") + ("?" + environ["QUERY_STRING"] if environ.get("QUERY_STRING") else ""))
        form: dict[str, str] = {}
        if method == "POST":
            size = int(environ.get("CONTENT_LENGTH") or 0)
            if size > MAX_BODY_BYTES:
                raise ValueError("요청 본문이 너무 큽니다.")
            raw = environ["wsgi.input"].read(size).decode("utf-8", "replace")
            form = {k: v[-1] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        cookies = SimpleCookie(environ.get("HTTP_COOKIE", ""))
        return Request(method, parsed.path, parse_qs(parsed.query), form, cookies)

    def current_user(self, request: Request) -> sqlite3.Row | None:
        cookie = request.cookies.get("session")
        if cookie is None:
            return None
        token_hash = sha256(cookie.value.encode("utf-8")).hexdigest()
        with get_db() as db:
            row = db.execute(
                """
                SELECT u.*, s.csrf_token FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ? AND s.expires_at > ?
                """,
                (token_hash, now()),
            ).fetchone()
            if row and row["is_blocked"]:
                db.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
                return None
            return row

    def require_login(self, request: Request) -> sqlite3.Row:
        user = self.current_user(request)
        if user is None:
            raise ValueError("로그인이 필요합니다.")
        return user

    def require_csrf(self, request: Request, user: sqlite3.Row) -> None:
        if request.form.get("csrf") != user["csrf_token"]:
            raise ValueError("CSRF 토큰이 올바르지 않습니다.")

    def route(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        routes = {
            ("GET", "/"): self.home,
            ("GET", "/signup"): self.signup_form,
            ("POST", "/signup"): self.signup,
            ("GET", "/login"): self.login_form,
            ("POST", "/login"): self.login,
            ("POST", "/logout"): self.logout,
            ("GET", "/profile"): self.profile,
            ("POST", "/profile"): self.update_profile,
            ("GET", "/products/new"): self.new_product_form,
            ("POST", "/products/new"): self.create_product,
            ("GET", "/chat"): self.chat,
            ("POST", "/chat"): self.send_message,
            ("GET", "/transfer"): self.transfer_form,
            ("POST", "/transfer"): self.transfer,
            ("GET", "/admin"): self.admin,
            ("POST", "/admin/block"): self.admin_block,
        }
        dynamic = self.dynamic_route(request)
        if dynamic:
            return dynamic
        handler = routes.get((request.method, request.path))
        if handler is None:
            return self.render(self.current_user(request), "404", "<p>페이지를 찾을 수 없습니다.</p>", HTTPStatus.NOT_FOUND)
        return handler(request)

    def dynamic_route(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str] | None:
        parts = [unquote(p) for p in request.path.strip("/").split("/") if p]
        if len(parts) == 2 and parts[0] == "products" and parts[1].isdigit() and request.method == "GET":
            return self.product_detail(request, int(parts[1]))
        if len(parts) == 2 and parts[0] == "users" and parts[1].isdigit() and request.method == "GET":
            return self.user_detail(request, int(parts[1]))
        if request.path == "/report" and request.method == "POST":
            return self.report(request)
        return None

    def render(self, user: sqlite3.Row | None, title: str, content: str, status: HTTPStatus = HTTPStatus.OK, extra_headers: list[tuple[str, str]] | None = None) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        nav = "<a href='/'>상품</a><a href='/chat'>채팅</a>"
        if user:
            admin = "<a href='/admin'>관리</a>" if user["is_admin"] else ""
            nav += f"<a href='/products/new'>상품 등록</a><a href='/transfer'>송금</a><a href='/profile'>내 정보</a>{admin}<form method='post' action='/logout'><input type='hidden' name='csrf' value='{escape(user['csrf_token'])}'><button>로그아웃</button></form>"
        else:
            nav += "<a href='/signup'>가입</a><a href='/login'>로그인</a>"
        body = f"""<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{escape(title)} - Tiny Market</title>
  <style>
    body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #f6f7f9; color: #1d232a; }}
    header {{ background: #233142; color: white; padding: 18px 24px; display: flex; gap: 18px; align-items: center; flex-wrap: wrap; }}
    header strong {{ font-size: 20px; margin-right: auto; }}
    header a, header button {{ color: white; background: transparent; border: 0; text-decoration: none; font: inherit; cursor: pointer; }}
    main {{ max-width: 980px; margin: 28px auto; padding: 0 18px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 14px; }}
    .card, form.panel, table {{ background: white; border: 1px solid #dde2e8; border-radius: 8px; padding: 16px; box-shadow: 0 1px 2px rgba(0,0,0,.04); }}
    input, textarea, select {{ width: 100%; box-sizing: border-box; margin: 6px 0 12px; padding: 10px; border: 1px solid #b8c1cc; border-radius: 6px; }}
    button, .button {{ background: #197278; color: white; border: 0; border-radius: 6px; padding: 9px 12px; text-decoration: none; cursor: pointer; }}
    .danger {{ background: #b23a48; }}
    .muted {{ color: #607080; }}
    table {{ width: 100%; border-collapse: collapse; padding: 0; overflow: hidden; }}
    th, td {{ border-bottom: 1px solid #edf0f3; padding: 10px; text-align: left; vertical-align: top; }}
  </style>
</head>
<body><header><strong>Tiny Market</strong>{nav}</header><main><h1>{escape(title)}</h1>{content}</main></body></html>"""
        headers = [
            ("Content-Type", "text/html; charset=utf-8"),
            ("X-Content-Type-Options", "nosniff"),
            ("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline' 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"),
            ("Referrer-Policy", "same-origin"),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        return status, headers, body

    def redirect(self, path: str, headers: list[tuple[str, str]] | None = None) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        return HTTPStatus.SEE_OTHER, [("Location", path), *(headers or [])], ""

    def home(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.current_user(request)
        q = (request.query.get("q") or [""])[0].strip()
        sql = """
            SELECT p.*, u.username FROM products p JOIN users u ON u.id = p.seller_id
            WHERE p.is_blocked = 0 AND u.is_blocked = 0
        """
        params: list[Any] = []
        if q:
            sql += " AND (p.name LIKE ? OR p.description LIKE ?)"
            params.extend([f"%{q}%", f"%{q}%"])
        sql += " ORDER BY p.created_at DESC"
        with get_db() as db:
            products = db.execute(sql, params).fetchall()
        cards = "".join(
            f"<article class='card'><h2><a href='/products/{p['id']}'>{escape(p['name'])}</a></h2><p>{escape(p['price'])}원</p><p class='muted'>판매자: {escape(p['username'])}</p></article>"
            for p in products
        ) or "<p>등록된 상품이 없습니다.</p>"
        content = f"<form method='get'><input name='q' value='{escape(q)}' placeholder='상품 검색'><button>검색</button></form><div class='grid'>{cards}</div>"
        return self.render(user, "상품 목록", content)

    def signup_form(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        return self.render(None, "회원가입", "<form class='panel' method='post'><label>아이디<input name='username'></label><label>비밀번호<input type='password' name='password'></label><label>소개<textarea name='bio'></textarea></label><button>가입</button></form>")

    def signup(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        username = normalize_username(request.form.get("username", ""))
        password_hash = hash_password(request.form.get("password", ""))
        bio = require_text(request.form.get("bio", "안녕하세요"), "소개", 200)
        with get_db() as db:
            try:
                db.execute(
                    "INSERT INTO users(username, password_hash, bio, balance, created_at) VALUES(?, ?, ?, ?, ?)",
                    (username, password_hash, bio, INITIAL_BALANCE, now()),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("이미 사용 중인 아이디입니다.") from exc
        return self.redirect("/login")

    def login_form(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        return self.render(None, "로그인", "<form class='panel' method='post'><label>아이디<input name='username'></label><label>비밀번호<input type='password' name='password'></label><button>로그인</button></form><p class='muted'>초기 관리자: admin / AdminPass123!</p>")

    def login(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        username = normalize_username(request.form.get("username", ""))
        with get_db() as db:
            user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if user is None or user["is_blocked"] or not verify_password(request.form.get("password", ""), user["password_hash"]):
                raise ValueError("아이디 또는 비밀번호가 올바르지 않습니다.")
            token = secrets.token_urlsafe(32)
            csrf = secrets.token_urlsafe(32)
            db.execute(
                "INSERT INTO sessions(token_hash, user_id, csrf_token, expires_at) VALUES(?, ?, ?, ?)",
                (sha256(token.encode("utf-8")).hexdigest(), user["id"], csrf, now() + SESSION_TTL_SECONDS),
            )
        return self.redirect("/", [("Set-Cookie", f"session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SECONDS}")])

    def logout(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.require_login(request)
        self.require_csrf(request, user)
        with get_db() as db:
            db.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
        return self.redirect("/", [("Set-Cookie", "session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")])

    def profile(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.require_login(request)
        content = f"""
        <p>잔액: {escape(user['balance'])}원</p>
        <form class='panel' method='post'>
          <input type='hidden' name='csrf' value='{escape(user['csrf_token'])}'>
          <label>소개<textarea name='bio'>{escape(user['bio'])}</textarea></label>
          <label>새 비밀번호<input type='password' name='password' placeholder='변경하지 않으려면 비움'></label>
          <button>수정</button>
        </form>"""
        return self.render(user, "내 정보", content)

    def update_profile(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.require_login(request)
        self.require_csrf(request, user)
        bio = require_text(request.form.get("bio", ""), "소개", 200)
        password = request.form.get("password", "")
        with get_db() as db:
            if password:
                db.execute("UPDATE users SET bio = ?, password_hash = ? WHERE id = ?", (bio, hash_password(password), user["id"]))
            else:
                db.execute("UPDATE users SET bio = ? WHERE id = ?", (bio, user["id"]))
        return self.redirect("/profile")

    def new_product_form(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.require_login(request)
        content = f"<form class='panel' method='post'><input type='hidden' name='csrf' value='{escape(user['csrf_token'])}'><label>상품명<input name='name'></label><label>설명<textarea name='description'></textarea></label><label>가격<input name='price' inputmode='numeric'></label><button>등록</button></form>"
        return self.render(user, "상품 등록", content)

    def create_product(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.require_login(request)
        self.require_csrf(request, user)
        name = require_text(request.form.get("name", ""), "상품명", 80)
        description = require_text(request.form.get("description", ""), "설명", 1000)
        price = parse_int(request.form.get("price", ""), "가격", 1)
        with get_db() as db:
            db.execute("INSERT INTO products(seller_id, name, description, price, created_at) VALUES(?, ?, ?, ?, ?)", (user["id"], name, description, price, now()))
        return self.redirect("/")

    def product_detail(self, request: Request, product_id: int) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.current_user(request)
        with get_db() as db:
            p = db.execute("SELECT p.*, u.username FROM products p JOIN users u ON u.id = p.seller_id WHERE p.id = ?", (product_id,)).fetchone()
        if p is None or p["is_blocked"]:
            return self.render(user, "상품 없음", "<p>조회할 수 없는 상품입니다.</p>", HTTPStatus.NOT_FOUND)
        report_form = ""
        if user:
            report_form = f"<form method='post' action='/report'><input type='hidden' name='csrf' value='{escape(user['csrf_token'])}'><input type='hidden' name='target_type' value='product'><input type='hidden' name='target_id' value='{p['id']}'><label>신고 사유<input name='reason'></label><button class='danger'>상품 신고</button></form>"
        content = f"<section class='card'><h2>{escape(p['name'])}</h2><p>{escape(p['description'])}</p><p>{escape(p['price'])}원</p><p>판매자: {escape(p['username'])}</p></section>{report_form}"
        return self.render(user, "상품 상세", content)

    def user_detail(self, request: Request, user_id: int) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.current_user(request)
        with get_db() as db:
            target = db.execute("SELECT id, username, bio, is_blocked FROM users WHERE id = ?", (user_id,)).fetchone()
        if target is None:
            return self.render(user, "사용자 없음", "<p>사용자를 찾을 수 없습니다.</p>", HTTPStatus.NOT_FOUND)
        report_form = ""
        if user and user["id"] != target["id"]:
            report_form = f"<form method='post' action='/report'><input type='hidden' name='csrf' value='{escape(user['csrf_token'])}'><input type='hidden' name='target_type' value='user'><input type='hidden' name='target_id' value='{target['id']}'><label>신고 사유<input name='reason'></label><button class='danger'>사용자 신고</button></form>"
        content = f"<section class='card'><h2>{escape(target['username'])}</h2><p>{escape(target['bio'])}</p><p>{'차단됨' if target['is_blocked'] else '정상'}</p></section>{report_form}"
        return self.render(user, "사용자 정보", content)

    def report(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.require_login(request)
        self.require_csrf(request, user)
        target_type = request.form.get("target_type", "")
        if target_type not in {"user", "product"}:
            raise ValueError("신고 대상이 올바르지 않습니다.")
        target_id = parse_int(request.form.get("target_id", ""), "대상", 1)
        reason = require_text(request.form.get("reason", ""), "신고 사유", 200)
        if target_type == "user" and target_id == user["id"]:
            raise ValueError("자기 자신은 신고할 수 없습니다.")
        with get_db() as db:
            try:
                db.execute("INSERT INTO reports(reporter_id, target_type, target_id, reason, created_at) VALUES(?, ?, ?, ?, ?)", (user["id"], target_type, target_id, reason, now()))
            except sqlite3.IntegrityError as exc:
                raise ValueError("이미 신고한 대상입니다.") from exc
            count = db.execute("SELECT COUNT(*) AS c FROM reports WHERE target_type = ? AND target_id = ?", (target_type, target_id)).fetchone()["c"]
            if count >= REPORT_THRESHOLD:
                table = "users" if target_type == "user" else "products"
                db.execute(f"UPDATE {table} SET is_blocked = 1 WHERE id = ?", (target_id,))
        return self.redirect("/")

    def chat(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.require_login(request)
        with get_db() as db:
            messages = db.execute(
                """
                SELECT m.*, u.username, r.username AS recipient
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                LEFT JOIN users r ON r.id = m.recipient_id
                WHERE m.recipient_id IS NULL OR m.sender_id = ? OR m.recipient_id = ?
                ORDER BY m.created_at DESC LIMIT 50
                """,
                (user["id"], user["id"]),
            ).fetchall()
            users = db.execute("SELECT id, username FROM users WHERE is_blocked = 0 ORDER BY username").fetchall()
        options = "<option value=''>전체 채팅</option>" + "".join(f"<option value='{u['id']}'>{escape(u['username'])}</option>" for u in users if u["id"] != user["id"])
        rows = "".join(f"<tr><td>{escape(m['username'])}</td><td>{escape(m['recipient'] or '전체')}</td><td>{escape(m['body'])}</td></tr>" for m in messages)
        content = f"<form class='panel' method='post'><input type='hidden' name='csrf' value='{escape(user['csrf_token'])}'><label>수신자<select name='recipient_id'>{options}</select></label><label>메시지<textarea name='body'></textarea></label><button>전송</button></form><table><tr><th>보낸 사람</th><th>대상</th><th>내용</th></tr>{rows}</table>"
        return self.render(user, "채팅", content)

    def send_message(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.require_login(request)
        self.require_csrf(request, user)
        body = require_text(request.form.get("body", ""), "메시지", 500)
        recipient_raw = request.form.get("recipient_id", "")
        recipient_id = parse_int(recipient_raw, "수신자", 1) if recipient_raw else None
        with get_db() as db:
            if recipient_id:
                target = db.execute("SELECT id FROM users WHERE id = ? AND is_blocked = 0", (recipient_id,)).fetchone()
                if target is None or recipient_id == user["id"]:
                    raise ValueError("수신자가 올바르지 않습니다.")
            db.execute("INSERT INTO messages(sender_id, recipient_id, body, created_at) VALUES(?, ?, ?, ?)", (user["id"], recipient_id, body, now()))
        return self.redirect("/chat")

    def transfer_form(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.require_login(request)
        with get_db() as db:
            users = db.execute("SELECT id, username FROM users WHERE is_blocked = 0 AND id != ? ORDER BY username", (user["id"],)).fetchall()
        options = "".join(f"<option value='{u['id']}'>{escape(u['username'])}</option>" for u in users)
        content = f"<p>잔액: {escape(user['balance'])}원</p><form class='panel' method='post'><input type='hidden' name='csrf' value='{escape(user['csrf_token'])}'><label>받는 사람<select name='recipient_id'>{options}</select></label><label>금액<input name='amount' inputmode='numeric'></label><label>메모<input name='memo'></label><button>송금</button></form>"
        return self.render(user, "송금", content)

    def transfer(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.require_login(request)
        self.require_csrf(request, user)
        recipient_id = parse_int(request.form.get("recipient_id", ""), "받는 사람", 1)
        amount = parse_int(request.form.get("amount", ""), "금액", 1)
        memo = require_text(request.form.get("memo", "송금"), "메모", 80)
        with get_db() as db:
            sender = db.execute("SELECT balance FROM users WHERE id = ? AND is_blocked = 0", (user["id"],)).fetchone()
            recipient = db.execute("SELECT id FROM users WHERE id = ? AND is_blocked = 0", (recipient_id,)).fetchone()
            if recipient is None or recipient_id == user["id"]:
                raise ValueError("받는 사람이 올바르지 않습니다.")
            if sender["balance"] < amount:
                raise ValueError("잔액이 부족합니다.")
            db.execute("UPDATE users SET balance = balance - ? WHERE id = ?", (amount, user["id"]))
            db.execute("UPDATE users SET balance = balance + ? WHERE id = ?", (amount, recipient_id))
            db.execute("INSERT INTO transfers(sender_id, recipient_id, amount, memo, created_at) VALUES(?, ?, ?, ?, ?)", (user["id"], recipient_id, amount, memo, now()))
        return self.redirect("/profile")

    def admin(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.require_login(request)
        if not user["is_admin"]:
            raise ValueError("관리자 권한이 필요합니다.")
        with get_db() as db:
            users = db.execute("SELECT id, username, is_blocked, balance FROM users ORDER BY id").fetchall()
            products = db.execute("SELECT id, name, is_blocked FROM products ORDER BY id").fetchall()
            reports = db.execute("SELECT target_type, target_id, COUNT(*) AS c FROM reports GROUP BY target_type, target_id").fetchall()
        user_rows = "".join(f"<tr><td>{u['id']}</td><td><a href='/users/{u['id']}'>{escape(u['username'])}</a></td><td>{u['balance']}</td><td>{u['is_blocked']}</td><td>{self.block_form(user, 'user', u['id'])}</td></tr>" for u in users)
        product_rows = "".join(f"<tr><td>{p['id']}</td><td><a href='/products/{p['id']}'>{escape(p['name'])}</a></td><td>{p['is_blocked']}</td><td>{self.block_form(user, 'product', p['id'])}</td></tr>" for p in products)
        report_rows = "".join(f"<tr><td>{escape(r['target_type'])}</td><td>{r['target_id']}</td><td>{r['c']}</td></tr>" for r in reports)
        content = f"<h2>사용자</h2><table><tr><th>ID</th><th>아이디</th><th>잔액</th><th>차단</th><th>처리</th></tr>{user_rows}</table><h2>상품</h2><table><tr><th>ID</th><th>상품</th><th>차단</th><th>처리</th></tr>{product_rows}</table><h2>신고 현황</h2><table><tr><th>대상</th><th>ID</th><th>횟수</th></tr>{report_rows}</table>"
        return self.render(user, "관리자", content)

    def block_form(self, user: sqlite3.Row, target_type: str, target_id: int) -> str:
        return f"<form method='post' action='/admin/block'><input type='hidden' name='csrf' value='{escape(user['csrf_token'])}'><input type='hidden' name='target_type' value='{target_type}'><input type='hidden' name='target_id' value='{target_id}'><button class='danger'>차단/해제</button></form>"

    def admin_block(self, request: Request) -> tuple[HTTPStatus, list[tuple[str, str]], str]:
        user = self.require_login(request)
        self.require_csrf(request, user)
        if not user["is_admin"]:
            raise ValueError("관리자 권한이 필요합니다.")
        target_type = request.form.get("target_type", "")
        target_id = parse_int(request.form.get("target_id", ""), "대상", 1)
        if target_type not in {"user", "product"}:
            raise ValueError("대상이 올바르지 않습니다.")
        table = "users" if target_type == "user" else "products"
        with get_db() as db:
            db.execute(f"UPDATE {table} SET is_blocked = CASE is_blocked WHEN 1 THEN 0 ELSE 1 END WHERE id = ?", (target_id,))
        return self.redirect("/admin")


def main() -> None:
    init_db()
    port = int(os.environ.get("PORT", "8000"))
    with make_server("127.0.0.1", port, App()) as server:
        print(f"Tiny Market running at http://127.0.0.1:{port}")
        server.serve_forever()


if __name__ == "__main__":
    main()
