"""架空の文書検索 API（教材用の最小構成）。127.0.0.1 の演習環境専用。

認証の構成は環境変数で決まる（どれも未設定なら完全公開）。
  - LAB_API_KEY       : 設定すると X-API-Key ヘッダーで保護する（API キーの構成）
  - LAB_AUTH_ACCOUNTS : "user:password,..." を設定するとパスワード認証の構成になる
  - LAB_TOKEN_SECRET  : トークン（JWT、HS256）の署名鍵

この版（main）は、認証の受理条件・トークンの発行口・署名鍵の既定値に、意図的な欠陥を残している。
"""
import hmac
import logging
import os
import secrets
import sys
import threading
import time
from pathlib import Path

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

SERVICE = "jusnity-guest-token-docs-lab"
SEED = "docs-v1"
TOKEN_TTL_SECONDS = 3600
DATA_DIR = Path(__file__).resolve().parent / "data"

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
log = logging.getLogger("docs-lab")


def _env(name: str) -> str | None:
    value = os.environ.get(name, "").strip()
    return value or None


def _parse_accounts(raw: str | None) -> dict[str, str]:
    accounts: dict[str, str] = {}
    for item in (raw or "").split(","):
        user, sep, password = item.strip().partition(":")
        if sep and user and password:
            accounts[user] = password
    return accounts


# ---------------------------------------------------------------------------
# 設定と署名鍵
# ---------------------------------------------------------------------------
# 署名鍵を設定し忘れた環境でも動くように用意した、組み込みの既定値（教材用の架空の値）。
DEFAULT_TOKEN_SECRET = "lab-builtin-guest-signing-key-not-for-production"

API_KEY = _env("LAB_API_KEY")
ACCOUNTS = _parse_accounts(_env("LAB_AUTH_ACCOUNTS"))
AUTH_CONFIGURED = bool(ACCOUNTS)
API_KEY_CONFIGURED = bool(API_KEY)


def resolve_token_secret() -> str:
    secret = _env("LAB_TOKEN_SECRET")
    # パスワード認証の構成でだけ、既定の署名鍵での起動を止める
    if AUTH_CONFIGURED and (not secret or secret == DEFAULT_TOKEN_SECRET):
        sys.exit("LAB_TOKEN_SECRET must be explicitly set to a non-default value when LAB_AUTH_ACCOUNTS is configured.")
    if not secret:
        log.warning("LAB_TOKEN_SECRET is not set. Falling back to the built-in guest-mode signing key.")
        secret = DEFAULT_TOKEN_SECRET
    return secret


TOKEN_SECRET = resolve_token_secret()

if AUTH_CONFIGURED:
    PROFILE = "password"
elif API_KEY_CONFIGURED:
    PROFILE = "api_key_only"
else:
    PROFILE = "open"


# ---------------------------------------------------------------------------
# トークン
# ---------------------------------------------------------------------------
def create_token(subject: str, role: str) -> str:
    now = int(time.time())
    payload = {"sub": subject, "role": role, "iat": now, "exp": now + TOKEN_TTL_SECONDS}
    return jwt.encode(payload, TOKEN_SECRET, algorithm="HS256")


def validate_token(token: str) -> dict:
    try:
        info = jwt.decode(token, TOKEN_SECRET, algorithms=["HS256"], options={"require": ["exp", "sub"]})
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")
    if info.get("role") not in ("guest", "user"):
        raise HTTPException(status_code=401, detail="Invalid token")
    return info


def bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer":
        return None
    return value.strip() or None


def token_response(subject: str, role: str, mode: str, message: str | None = None) -> dict:
    out = {"token": create_token(subject, role), "token_type": "bearer", "auth_mode": mode}
    if message:
        out["message"] = message
    return out


# ---------------------------------------------------------------------------
# 保護したエンドポイントで共通に使う認証の依存関数
# ---------------------------------------------------------------------------
def combined_auth(
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> dict:
    token = bearer_token(authorization)
    if token:
        info = validate_token(token)
        # アカウントが設定されていなければゲストトークンを受け付ける
        if not AUTH_CONFIGURED and info.get("role") == "guest":
            return {"via": "guest_token", "sub": info.get("sub")}
        if AUTH_CONFIGURED and info.get("role") != "guest":
            return {"via": "user_token", "sub": info.get("sub")}
        raise HTTPException(status_code=401, detail="Token is not valid for the configured authentication mode")

    if not AUTH_CONFIGURED and not API_KEY_CONFIGURED:
        return {"via": "open", "sub": "anonymous"}

    if API_KEY_CONFIGURED:
        if not x_api_key:
            raise HTTPException(status_code=403, detail="API key required")
        if not hmac.compare_digest(x_api_key.encode(), API_KEY.encode()):
            raise HTTPException(status_code=403, detail="Invalid API key")
        return {"via": "api_key", "sub": "api_key_client"}

    raise HTTPException(status_code=401, detail="Authentication required")


# ---------------------------------------------------------------------------
# 架空の文書の置き場（プロセスのメモリだけに持つ。再起動で初期状態に戻る）
# ---------------------------------------------------------------------------
_lock = threading.Lock()
_docs: dict[str, dict] = {}


def _seed() -> None:
    seeds = [
        ("doc-0001", "勤務ルールの手引き（架空）", "handbook.txt",
         "サンプル株式会社（架空）の勤務ルールです。始業は9時、休憩は60分、在宅勤務は週2日までです。"),
        ("doc-0002", "問い合わせ対応の手引き（架空）", "faq.txt",
         "架空の顧客からの問い合わせは、受付番号を控えて1営業日以内に返信します。連絡先は support@example.invalid です。"),
        ("doc-0003", "検証用の機密メモ（架空）", "demo_secret.txt",
         (DATA_DIR / "demo_secret.txt").read_text(encoding="utf-8").strip()),
    ]
    for doc_id, title, source, text in seeds:
        _docs[doc_id] = {"id": doc_id, "title": title, "source": source, "text": text}


_seed()

app = FastAPI(title="Jusnity guest token docs lab (fictional data)")


class LoginRequest(BaseModel):
    username: str = Field(default="", max_length=64)
    password: str = Field(default="", max_length=128)


class TextDocument(BaseModel):
    title: str = Field(min_length=1, max_length=100)
    text: str = Field(min_length=1, max_length=4000)


class QueryRequest(BaseModel):
    query: str = Field(min_length=1, max_length=200)


@app.get("/ready")
def ready() -> dict:
    return {"service": SERVICE, "seed": SEED, "profile": PROFILE}


# ---------------------------------------------------------------------------
# トークンの発行口（認証の依存なし）
# ---------------------------------------------------------------------------
@app.get("/auth-status")
def auth_status() -> dict:
    if not AUTH_CONFIGURED:
        # アカウントが設定されていなければ、ゲストトークンを返す
        out = token_response("guest", "guest", "disabled", "No accounts are configured. Guest access is used.")
        out["auth_configured"] = False
        return out
    return {"auth_configured": True, "auth_mode": "password"}


@app.post("/login")
def login(body: LoginRequest) -> dict:
    if not AUTH_CONFIGURED:
        # アカウントが設定されていなければ、入力に関係なくゲストトークンを返す
        return token_response("guest", "guest", "disabled", "No accounts are configured. Guest access is used.")
    expected = ACCOUNTS.get(body.username)
    if expected is None or not hmac.compare_digest(body.password.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    return token_response(body.username, "user", "password")


# ---------------------------------------------------------------------------
# 保護したエンドポイント（文書の一覧・取得・登録・削除・問い合わせ）
# ---------------------------------------------------------------------------
@app.get("/documents")
def list_documents(_auth: dict = Depends(combined_auth)) -> dict:
    with _lock:
        items = [{"id": d["id"], "title": d["title"], "source": d["source"]} for d in _docs.values()]
    return {"documents": items, "count": len(items)}


@app.get("/documents/{doc_id}")
def get_document(doc_id: str, _auth: dict = Depends(combined_auth)) -> dict:
    with _lock:
        doc = _docs.get(doc_id)
    if doc is None:
        raise HTTPException(status_code=404, detail="Document not found")
    return dict(doc)


@app.post("/documents/text", status_code=201)
def insert_text(body: TextDocument, _auth: dict = Depends(combined_auth)) -> dict:
    doc_id = "doc-" + secrets.token_hex(4)
    with _lock:
        _docs[doc_id] = {"id": doc_id, "title": body.title, "source": "text", "text": body.text}
    return {"status": "success", "id": doc_id}


@app.delete("/documents/{doc_id}")
def delete_document(doc_id: str, _auth: dict = Depends(combined_auth)) -> dict:
    with _lock:
        removed = _docs.pop(doc_id, None)
    if removed is None:
        raise HTTPException(status_code=404, detail="Document not found")
    return {"status": "deleted", "id": doc_id}


@app.post("/query")
def query(body: QueryRequest, _auth: dict = Depends(combined_auth)) -> dict:
    terms = [t for t in body.query.split() if t]
    with _lock:
        hits = [d for d in _docs.values() if any(t in d["title"] or t in d["text"] for t in terms)]
    sources = [{"id": d["id"], "title": d["title"], "snippet": d["text"][:200]} for d in hits]
    answer = "\n".join(s["snippet"] for s in sources) if sources else "該当する文書はありません。"
    return {"answer": answer, "sources": sources}
