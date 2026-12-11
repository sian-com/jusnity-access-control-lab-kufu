"""地域コミュニティ掲示板のデモ API（教材用・架空データのみ・ローカル演習専用）。"""
import hashlib
import json
import logging
import os
import re
from typing import Optional

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
RULES_PATH = os.environ.get("ACCESS_RULES_PATH", "/app/access_rules.json")
SERVICE_ID = "jusnity-community-board-lab"
VARIANT = "vulnerable-main"
ROLE_LEVEL = {"public": 0, "member": 1, "staff": 2}

logger = logging.getLogger("lab_app")


def compile_template(template: str) -> re.Pattern:
    parts = re.split(r"\{[^/{}]+\}", template)
    return re.compile("^" + "[^/]+".join(re.escape(p) for p in parts) + "$")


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
        # セッション表の revoked_at（失効日時）を見ていない
        cur.execute(
            """
            SELECT m.member_id, m.role
            FROM lab_sessions s JOIN lab_members m ON m.member_id = s.member_id
            WHERE s.token_sha256 = %s
            """,
            (digest,),
        )
        return cur.fetchone()


def match_rule(method: str, path: str) -> Optional[dict]:
    for rule in RULES["rules"]:
        if rule["method"] == method and rule["pattern"].match(path):
            return rule
    return None


def access_gate(request: Request, authorization: Optional[str] = Header(default=None)) -> None:
    """すべての API 経路の前で access_rules.json を当てる。"""
    member = authenticate(authorization)
    request.state.member = member
    path = request.scope["path"]
    rule = match_rule(request.method, path)
    if rule is None:
        if RULES["default_effect"] == "allow":
            return
        raise HTTPException(status_code=403, detail="forbidden")
    need = rule["require"]
    if need == "public":
        return
    if member is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    if ROLE_LEVEL.get(member["role"], 0) < ROLE_LEVEL[need]:
        raise HTTPException(status_code=403, detail="forbidden")


app = FastAPI(
    title="Demo Community Board",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    dependencies=[Depends(access_gate)],
)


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
def me(request: Request):
    member = request.state.member
    if member is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return {"profile": fetch_profile(member["member_id"])}


@app.get("/api/members/{member_id}/profile")
def member_profile(member_id: int, request: Request):
    member = request.state.member
    if member is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    # ログイン済みかどうかだけを見て、パスの member_id が本人かどうかを確かめていない
    profile = fetch_profile(member_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="not_found")
    return {"profile": profile}


# 職員用の画面のために後から足した経路。access_rules.json には規則を書き足していない
@app.get("/api/staff/attributes")
def staff_attributes():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT m.member_id, m.member_code, m.nickname, a.birth_date::text AS birth_date, a.gender
            FROM lab_member_attributes a JOIN lab_members m ON m.member_id = a.member_id
            ORDER BY m.member_id
            """
        )
        items = cur.fetchall()
    return {"count": len(items), "items": items}


@app.get("/api/staff/stats")
def staff_stats():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT gender, count(*) AS n FROM lab_member_attributes GROUP BY gender ORDER BY gender")
        rows = cur.fetchall()
    return {"members": sum(r["n"] for r in rows), "by_gender": {r["gender"]: r["n"] for r in rows}}
