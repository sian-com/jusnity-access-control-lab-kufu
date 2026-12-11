"""地域コミュニティ掲示板のデモ API（教材用・架空データのみ・ローカル演習専用）。"""
import hashlib
import json
import logging
import os
import re
from typing import Optional

import psycopg
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
RULES_PATH = os.environ.get("ACCESS_RULES_PATH", "/app/access_rules.json")
SERVICE_ID = "jusnity-community-board-lab"
VARIANT = "hardened-solution"
ROLE_LEVEL = {"public": 0, "member": 1, "staff": 2}
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")

logger = logging.getLogger("lab_app")


def compile_template(template: str) -> re.Pattern:
    parts = re.split(r"\{[^/{}]+\}", template)
    return re.compile(r"\A" + r"[^/\r\n]+".join(re.escape(p) for p in parts) + r"\Z")


def sanitize_log_value(value: str, limit: int) -> str:
    return CONTROL_CHARS_RE.sub(" ", value)[:limit]


def load_rules(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    rules = []
    for item in raw.get("rules", []):
        require = item["require"]
        if require not in ROLE_LEVEL:
            raise ValueError(f"unknown require value: {require}")
        rules.append(
            {
                "method": item["method"].upper(),
                "pattern": compile_template(item["path"]),
                "require": require,
                "kind": item.get("kind", "unclassified"),
            }
        )
    return {"default_effect": raw.get("default_effect"), "rules": rules}


RULES = load_rules(RULES_PATH)


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def authenticate(authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with get_conn() as conn, conn.cursor() as cur:
        # 運用層：lab_revoke_all_sessions() などで失効したセッションは認証に使わない
        cur.execute(
            """
            SELECT m.member_id, m.role
            FROM lab_sessions s JOIN lab_members m ON m.member_id = s.member_id
            WHERE s.token_sha256 = %s AND s.revoked_at IS NULL
            """,
            (digest,),
        )
        return cur.fetchone()


def record_event(member: Optional[dict], kind: str, target: str, decision: str) -> None:
    """運用層：誰が・どの種類の経路の・どの対象に・どう判定されたかだけを残す（個人情報の本文やトークンは入れない）。"""
    actor = member["member_id"] if member else None
    clean_kind = sanitize_log_value(kind, 64)
    clean_target = sanitize_log_value(target, 160)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO lab_access_events (actor_member_id, endpoint_kind, target_ref, decision)
            VALUES (%s, %s, %s, %s)
            """,
            (actor, clean_kind, clean_target, decision),
        )


def match_rule(method: str, path: str) -> Optional[dict]:
    for rule in RULES["rules"]:
        if rule["method"] == method and rule["pattern"].match(path):
            return rule
    return None


app = FastAPI(
    title="Demo Community Board",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    redirect_slashes=False,
)


@app.middleware("http")
async def access_gate(request: Request, call_next):
    """未登録パスや末尾スラッシュを含め、すべての HTTP リクエストの前で access_rules.json を当てる。"""
    path = request.scope["path"]
    try:
        member = authenticate(request.headers.get("authorization"))
        request.state.member = member
        rule = match_rule(request.method, path)
        if rule is None:
            # default_effect が "allow" 以外（書き損じ・未設定を含む）は拒否に倒す
            if RULES["default_effect"] != "allow":
                record_event(member, "unlisted", path, "denied_by_default")
                return JSONResponse(status_code=403, content={"detail": "forbidden"})
        else:
            need = rule["require"]
            if need != "public":
                if member is None:
                    record_event(None, rule["kind"], path, "denied_unauthenticated")
                    return JSONResponse(status_code=401, content={"detail": "authentication_required"})
                if ROLE_LEVEL.get(member["role"], 0) < ROLE_LEVEL[need]:
                    record_event(member, rule["kind"], path, "denied_forbidden")
                    return JSONResponse(status_code=403, content={"detail": "forbidden"})
    except psycopg.Error as exc:
        logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
        return JSONResponse(status_code=500, content={"detail": "internal_server_error"})
    return await call_next(request)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def fetch_profile(member_id: int) -> Optional[dict]:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT m.member_code, m.nickname, m.email, m.phone, m.area,
                   a.birth_date::text AS birth_date, a.gender
            FROM lab_members m LEFT JOIN lab_member_attributes a ON a.member_id = m.member_id
            WHERE m.member_id = %s
            """,
            (member_id,),
        )
        return cur.fetchone()


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM lab_members WHERE role = 'member'")
        n = cur.fetchone()["n"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "members_seeded": n}


@app.get("/api/board")
def board():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT p.post_id, m.member_code, m.nickname, m.area, p.body
            FROM lab_posts p JOIN lab_members m ON m.member_id = p.member_id
            ORDER BY p.post_id
            """
        )
        posts = cur.fetchall()
    return {"posts": posts}


@app.get("/api/me")
def me(request: Request, response: Response):
    member = request.state.member
    if member is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    response.headers["Cache-Control"] = "no-store"
    record_event(member, "me", request.scope["path"], "allowed")
    return {"profile": fetch_profile(member["member_id"])}


@app.get("/api/members/{member_id}/profile")
def member_profile(member_id: int, request: Request, response: Response):
    member = request.state.member
    path = request.scope["path"]
    if member is None:
        record_event(None, "member_profile", path, "denied_unauthenticated")
        raise HTTPException(status_code=401, detail="authentication_required")
    # コード層：パスの member_id がログイン中の本人でなければ、存在の有無にかかわらず同じ 403 を返す
    if member_id != member["member_id"]:
        record_event(member, "member_profile", path, "denied_forbidden")
        raise HTTPException(status_code=403, detail="forbidden")
    profile = fetch_profile(member_id)
    if profile is None:
        record_event(member, "member_profile", path, "denied_forbidden")
        raise HTTPException(status_code=403, detail="forbidden")
    response.headers["Cache-Control"] = "no-store"
    record_event(member, "member_profile", path, "allowed")
    return {"profile": profile}


# 職員用の経路。access_rules.json で require: "staff" を指定している（設定層）
@app.get("/api/staff/attributes")
def staff_attributes(request: Request, response: Response):
    # データ層：本人の識別子（member_id・会員コード・表示名・連絡先）を付けず、仮名キーの順で返す
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.attr_ref::text AS attr_ref, a.birth_date::text AS birth_date, a.gender
            FROM lab_member_attributes a
            ORDER BY a.attr_ref
            """
        )
        items = cur.fetchall()
    response.headers["Cache-Control"] = "no-store"
    record_event(request.state.member, "staff_attributes", request.scope["path"], "allowed")
    return {"count": len(items), "items": items}


@app.get("/api/staff/stats")
def staff_stats(request: Request, response: Response):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT gender, count(*) AS n FROM lab_member_attributes GROUP BY gender ORDER BY gender")
        rows = cur.fetchall()
    response.headers["Cache-Control"] = "no-store"
    record_event(request.state.member, "staff_stats", request.scope["path"], "allowed")
    return {"members": sum(r["n"] for r in rows), "by_gender": {r["gender"]: r["n"] for r in rows}}
