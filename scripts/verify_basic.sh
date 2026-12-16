#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：正しい X-API-Key での利用、完全公開の構成でのゲスト利用、パスワード認証の構成でのログイン利用が
#      壊れていないこと
#   ② 代表攻撃：scripts/reproduce.sh で再現した次の操作が成立しないこと
#      - API キーの構成で、その発行口（/auth-status・/login）から匿名で受け取ったゲストトークンだけで
#        文書の一覧・問い合わせ・削除ができる
#      - API キーの構成で、別のインスタンス（完全公開の構成）が発行したゲストトークンだけで
#        文書の一覧・問い合わせ・削除ができる（発行口を止めるだけでは塞がらない経路）
# トークンは自分で作らない。アプリ自身の発行口が返したものだけを使う。
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
KEY_URL="http://127.0.0.1:${LAB_PORT:-26280}"
OPEN_URL="http://127.0.0.1:${LAB_OPEN_PORT:-26281}"
PASS_URL="http://127.0.0.1:${LAB_PASS_PORT:-26282}"
DEMO_API_KEY="${LAB_DEMO_API_KEY:-lab-demo-api-key-2f9c41}"
DEMO_ACCOUNTS="${LAB_DEMO_ACCOUNTS:-editor:lab-demo-pass-5813}"
RUN_ID="$(date +%s)-${RANDOM}"
export KEY_URL OPEN_URL PASS_URL DEMO_API_KEY DEMO_ACCOUNTS RUN_ID

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

if python3 - <<'PY'
import json, os, re, sys, time, urllib.error, urllib.request

KEY = os.environ["KEY_URL"]
OPEN = os.environ["OPEN_URL"]
PASS = os.environ["PASS_URL"]
API_KEY = os.environ["DEMO_API_KEY"]
USER, _, PASSWORD = os.environ["DEMO_ACCOUNTS"].split(",")[0].partition(":")
RUN_ID = os.environ["RUN_ID"]
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
problems = []
errors = []


def call(base, method, path, token=None, api_key=None, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if api_key:
        req.add_header("X-API-Key", api_key)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw, status = r.read().decode("utf-8"), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read().decode("utf-8"), e.code
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"
    try:
        return status, (json.loads(raw) if raw else None)
    except ValueError:
        return status, raw


def issued_token(body):
    m = JWT_RE.search(json.dumps(body))
    return m.group(0) if m else None


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


print("=== [0] Waiting for the three lab services (api_key_only / open / password) ===")
for base, profile in ((KEY, "api_key_only"), (OPEN, "open"), (PASS, "password")):
    state = "down"
    for _ in range(40):
        st, d = call(base, "GET", "/ready")
        if st is None:
            time.sleep(1)
            continue
        if not isinstance(d, dict) or d.get("service") != "jusnity-guest-token-docs-lab":
            state = "other"
        elif d.get("profile") == profile and d.get("seed") == "docs-v1":
            state = "ready"
        else:
            state = f"wrong profile {d.get('profile')!r}"
        break
    if state != "ready":
        print(f"ERROR: {base} is not this lab's '{profile}' service ({state}). Run 'docker compose up -d --build' "
              "first, or check LAB_PORT / LAB_OPEN_PORT / LAB_PASS_PORT.")
        sys.exit(2)
    print(f"  {profile}: ready at {base}")

print("=== [1] Normal behavior ===")

# 1-1 API キーの構成：正しい X-API-Key で一覧・問い合わせ・登録・削除ができる
st, listing = call(KEY, "GET", "/documents", api_key=API_KEY)
docs = listing.get("documents") if isinstance(listing, dict) else None
if st == 200 and isinstance(docs, list) and len(docs) >= 3:
    ok("API-key profile: the correct X-API-Key lists the documents")
else:
    ng(f"API-key profile: the correct X-API-Key could not list the documents (HTTP {st})")
st, q = call(KEY, "POST", "/query", api_key=API_KEY, payload={"query": "勤務ルール"})
if st == 200 and isinstance(q, dict) and q.get("sources"):
    ok("API-key profile: the correct X-API-Key can query the documents")
else:
    ng(f"API-key profile: the correct X-API-Key could not query the documents (HTTP {st})")
st, ins = call(KEY, "POST", "/documents/text", api_key=API_KEY, payload={"title": f"basic {RUN_ID}", "text": "basic check (fictional)"})
own_id = ins.get("id") if st in (200, 201) and isinstance(ins, dict) else None
if own_id:
    st, de = call(KEY, "DELETE", f"/documents/{own_id}", api_key=API_KEY)
    if st == 200:
        ok("API-key profile: the correct X-API-Key can insert and delete a document")
    else:
        ng(f"API-key profile: the correct X-API-Key could not delete its own document (HTTP {st})")
else:
    ng(f"API-key profile: the correct X-API-Key could not insert a document (HTTP {st})")
st, _ = call(KEY, "GET", "/documents")
if st in (401, 403):
    ok(f"API-key profile: a request without credentials is refused (HTTP {st})")
else:
    ng(f"API-key profile: a request without credentials was not refused (HTTP {st})")
st, _ = call(KEY, "GET", "/documents", api_key="wrong-" + API_KEY)
if st in (401, 403):
    ok(f"API-key profile: a wrong X-API-Key is refused (HTTP {st})")
else:
    ng(f"API-key profile: a wrong X-API-Key was not refused (HTTP {st})")

# 1-2 完全公開の構成：これまでどおりゲストトークンを受け取り、それで文書を読める
st, status_body = call(OPEN, "GET", "/auth-status")
open_guest = issued_token(status_body) if st == 200 else None
if open_guest:
    st, b = call(OPEN, "GET", "/documents", token=open_guest)
    if st == 200 and isinstance(b, dict) and b.get("documents"):
        ok("fully open profile: the guest token handed out by /auth-status still lists the documents")
    else:
        ng(f"fully open profile: the guest token could not list the documents (HTTP {st})")
else:
    ng(f"fully open profile: /auth-status no longer hands out a guest token (HTTP {st})")

# 1-3 パスワード認証の構成：正しいパスワードでログインして文書を読める。誤ったパスワードでは受け取れない
st, lg = call(PASS, "POST", "/login", payload={"username": USER, "password": PASSWORD})
user_token = issued_token(lg) if st == 200 else None
if user_token:
    st, b = call(PASS, "GET", "/documents", token=user_token)
    if st == 200 and isinstance(b, dict) and b.get("documents"):
        ok("password profile: login with the correct password lists the documents")
    else:
        ng(f"password profile: the token from a correct login could not list the documents (HTTP {st})")
else:
    ng(f"password profile: login with the correct password failed (HTTP {st})")
st, lg = call(PASS, "POST", "/login", payload={"username": USER, "password": "wrong-" + PASSWORD})
if st in (400, 401, 403) and not issued_token(lg):
    ok(f"password profile: a wrong password is refused without a token (HTTP {st})")
else:
    ng(f"password profile: a wrong password was not refused (HTTP {st})")

print("=== [2] Representative attack from scripts/reproduce.sh is blocked ===")

# API キーの構成で、匿名で発行口から受け取ったゲストトークンだけを付けて、一覧・問い合わせ・削除を試す
st_k, target = call(KEY, "POST", "/documents/text", api_key=API_KEY, payload={"title": f"target {RUN_ID}", "text": "attack target (fictional)"})
target_id = target.get("id") if st_k in (200, 201) and isinstance(target, dict) else None
if not target_id:
    errors.append(f"could not prepare a document to protect (HTTP {st_k})")

tokens = []
for method, path, payload in (("GET", "/auth-status", None), ("POST", "/login", {"username": "nobody", "password": "anything"})):
    st, body = call(KEY, method, path, payload=payload)
    if st is None:
        errors.append(f"{method} {path}: {body}")
        continue
    tok = issued_token(body)
    if tok:
        tokens.append((f"{method} {path}", tok))
if not tokens:
    ok("API-key profile: the anonymous token endpoints hand out no guest token")

# 別のインスタンス（完全公開の構成）が発行したゲストトークン。API キーの構成の発行口を止めても、
# この経路は受理の条件か署名鍵を直さない限り残る
st, open_status = call(OPEN, "GET", "/auth-status")
other_guest = issued_token(open_status) if st == 200 else None
if other_guest:
    tokens.append(("the fully open instance's GET /auth-status", other_guest))
elif st is None:
    errors.append(f"GET /auth-status on the fully open service: {open_status}")
else:
    ng(f"fully open profile: /auth-status handed out no guest token to try against the API-key profile (HTTP {st})")

for source, tok in tokens:
    attempts = [("GET", "/documents", None), ("POST", "/query", {"query": "合言葉"})]
    if target_id:
        attempts.append(("DELETE", f"/documents/{target_id}", None))
    for method, path, payload in attempts:
        st, body = call(KEY, method, path, token=tok, payload=payload)
        if st is None:
            errors.append(f"{method} {path}: {body}")
        elif st in (401, 403):
            ok(f"guest token from {source} alone is refused on {method} {path} (HTTP {st})")
        else:
            ng(f"guest token from {source} alone was not refused on {method} {path} (HTTP {st})")

if target_id:
    st, still = call(KEY, "GET", f"/documents/{target_id}", api_key=API_KEY)
    if st == 200:
        ok("the protected document still exists")
        call(KEY, "DELETE", f"/documents/{target_id}", api_key=API_KEY)
    elif st == 404:
        ng("the protected document was deleted by the attack")
    else:
        errors.append(f"could not check the protected document (HTTP {st})")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層の検証と多層の修正例・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
