#!/usr/bin/env bash
# 修正済みの構成（solution）で、4つの層の修正をそれぞれ別に確かめる。どの層の修正を戻しても落ちる。
# 127.0.0.1 の自分のラボだけに送る。第三者のシステムには実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21680}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-community-board-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

psql_q() {
  docker compose exec -T db psql -X -q -v ON_ERROR_STOP=1 -U postgres -d lab_community -t -A -c "$1"
}

# 実行のたびに新しいセッションを発行する（目印を毎回変える）
issue_token() {
  local member_id="$1" token digest out
  token="labtok_$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  digest="$(printf '%s' "$token" | python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')"
  out="$(psql_q "INSERT INTO lab_sessions (token_sha256, member_id) VALUES ('${digest}', ${member_id}) RETURNING session_id;" || true)"
  if ! [[ "$out" =~ ^[0-9]+$ ]]; then
    echo "FAIL: could not issue a session for member ${member_id} (got '${out}')" >&2
    return 1
  fi
  printf '%s' "$token"
}

# expect <HTTP状態> <トークンまたは -> <パス> <保存先>（応答ヘッダーは <保存先>.hdr）
expect() {
  [[ $# -eq 4 ]] || fail "expect needs exactly 4 arguments (got $#)"
  local want="$1" tok="$2" path="$3" out="$4" code
  if [[ "$tok" == "-" ]]; then
    code="$(curl -sS -D "${out}.hdr" -o "$out" -w '%{http_code}' -m 5 "${BASE_URL}${path}")" || fail "curl failed for ${path}"
  else
    code="$(curl -sS -D "${out}.hdr" -o "$out" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${tok}" "${BASE_URL}${path}")" || fail "curl failed for ${path}"
  fi
  [[ "$code" == "$want" ]] || fail "expected HTTP ${want} for ${path}, got ${code}"
}

# expect_body <ファイル> <期待するJSON>：エラー応答の本文が完全に一致するか
expect_body() {
  [[ $# -eq 2 ]] || fail "expect_body needs exactly 2 arguments (got $#)"
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: body {got} != {want} ({sys.argv[1]})")
PY
}

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import json, sys; d = json.load(sys.stdin); sys.exit(0 if d.get("service") == "jusnity-community-board-lab" and d.get("variant") == "hardened-solution" and d.get("members_seeded") == 6 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)"

api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
[[ -n "$api_cid" && -n "$db_cid" && -n "$gw_cid" ]] || fail "compose containers not found for this project"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    out = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"FAIL: docker inspect failed for {cid}")
    return json.loads(out.stdout)
for name, cid in (("api", api_cid), ("db", db_cid)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {name} has published host ports: {ports(cid)}")
gw = ports(gw_cid).get("8080/tcp") or []
if len(gw) != 1 or gw[0].get("HostIp") != "127.0.0.1" or gw[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway is not bound strictly to 127.0.0.1:{port}: {ports(gw_cid)}")
print(f"PASS [0]: only gateway is published, on 127.0.0.1:{port}.")
PY

start_max="$(psql_q "SELECT coalesce(max(event_id), 0) FROM lab_access_events;")"
[[ "$start_max" =~ ^[0-9]+$ ]] || fail "could not read lab_access_events (got '${start_max}')"
TOK_A="$(issue_token 1)"
TOK_B="$(issue_token 2)"
TOK_C="$(issue_token 3)"
TOK_S="$(issue_token 9)"
[[ -n "$TOK_A" && -n "$TOK_B" && -n "$TOK_C" && -n "$TOK_S" ]] || fail "empty session token"
BAD_TOK="labtok_invalid_$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
UNAUTH='{"detail": "authentication_required"}'
FORBID='{"detail": "forbidden"}'

echo "=== [1] Config layer: rules deny by default; staff routes need the staff role; public and member routes still work ==="
rules_default="$(docker compose exec -T api python3 -c 'import json; print(json.load(open("/app/access_rules.json"))["default_effect"])')"
[[ "$rules_default" == "deny" ]] || fail "access_rules.json default_effect must be deny, got '${rules_default}'"
for path in "/api/staff/attributes" "/api/staff/stats" "/api/staff/attributes?format=full"; do
  expect 401 - "$path" "$TMP_DIR/l1_anon.json"
  expect_body "$TMP_DIR/l1_anon.json" "$UNAUTH"
  expect 401 "$BAD_TOK" "$path" "$TMP_DIR/l1_bad.json"
  expect_body "$TMP_DIR/l1_bad.json" "$UNAUTH"
  expect 403 "$TOK_A" "$path" "$TMP_DIR/l1_member.json"
  expect_body "$TMP_DIR/l1_member.json" "$FORBID"
done
expect 403 - "/api/staff/attributes/" "$TMP_DIR/l1_slash.json"
expect_body "$TMP_DIR/l1_slash.json" "$FORBID"
if grep -q -e '1985-04-12' -e '1990-08-23' "$TMP_DIR/l1_slash.json"; then
  fail "trailing-slash variant leaked birth dates"
fi
expect 200 "$TOK_S" "/api/staff/attributes" "$TMP_DIR/l1_staff_attr.json"
expect 200 "$TOK_S" "/api/staff/stats" "$TMP_DIR/l1_staff_stats.json"
expect 200 - "/api/board" "$TMP_DIR/l1_board.json"
expect 200 "$TOK_A" "/api/me" "$TMP_DIR/l1_me.json"
python3 - "$TMP_DIR/l1_staff_stats.json" "$TMP_DIR/l1_board.json" "$TMP_DIR/l1_me.json" <<'PY'
import json, pathlib, sys
stats, board, me = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:4])
if stats.get("members") != 6 or sum((stats.get("by_gender") or {}).values()) != 6:
    sys.exit(f"FAIL: staff stats should count 6 members, got {stats}")
if len(board.get("posts") or []) != 3:
    sys.exit(f"FAIL: public board should still list 3 posts, got {board}")
if (me.get("profile") or {}).get("email") != "taro.yamada@example.invalid":
    sys.exit("FAIL: /api/me should still return member 1's own profile")
PY
echo "PASS [1]: anonymous/invalid-token=401 and member=403 on 3 staff paths, trailing slash not served, staff=200, board and /api/me still work."

echo "=== [2] Code layer: a member reads only their own profile ==="
expect 200 "$TOK_A" "/api/members/1/profile" "$TMP_DIR/l2_own_a.json"
expect 200 "$TOK_B" "/api/members/2/profile" "$TMP_DIR/l2_own_b.json"
grep -qi '^cache-control: no-store' "$TMP_DIR/l2_own_a.json.hdr" || fail "own profile response lacks Cache-Control: no-store"
python3 - "$TMP_DIR/l2_own_a.json" "$TMP_DIR/l2_own_b.json" <<'PY'
import json, pathlib, sys
a, b = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")).get("profile") or {} for p in sys.argv[1:3])
if a.get("email") != "taro.yamada@example.invalid" or a.get("birth_date") != "1985-04-12":
    sys.exit(f"FAIL: member 1 own profile wrong: {a}")
if b.get("email") != "hanako.sato@example.invalid" or b.get("birth_date") != "1990-08-23":
    sys.exit(f"FAIL: member 2 own profile wrong: {b}")
PY
for spec in "A:/api/members/2/profile" "A:/api/members/0002/profile" "A:/api/members/2%0A/profile" "A:/api/members/9/profile" "A:/api/members/99999/profile" "C:/api/members/1/profile" "S:/api/members/1/profile"; do
  who="${spec%%:*}"
  path="${spec#*:}"
  case "$who" in
    A) tok="$TOK_A" ;;
    C) tok="$TOK_C" ;;
    S) tok="$TOK_S" ;;
    *) fail "unknown actor ${who}" ;;
  esac
  expect 403 "$tok" "$path" "$TMP_DIR/l2_deny.json"
  expect_body "$TMP_DIR/l2_deny.json" "$FORBID"
done
expect 401 - "/api/members/1/profile" "$TMP_DIR/l2_anon.json"
expect_body "$TMP_DIR/l2_anon.json" "$UNAUTH"
echo "PASS [2]: own profiles=200; other member, zero-padded id, staff id, missing id, and staff reading a member all return the same 403; anonymous=401."

echo "=== [3] Data layer: the staff attribute list has only a pseudonymous key, birth_date and gender ==="
db_refs="$(psql_q "SELECT string_agg(attr_ref::text, ',' ORDER BY attr_ref::text) FROM lab_member_attributes;")"
python3 - "$TMP_DIR/l1_staff_attr.json" "$TMP_DIR/l1_board.json" "$TMP_DIR/l1_me.json" "$TMP_DIR/l2_own_a.json" "$db_refs" <<'PY'
import json, pathlib, re, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
obj = json.loads(raw)
text = json.dumps(obj, ensure_ascii=False)
others = "".join(pathlib.Path(p).read_text(encoding="utf-8") for p in sys.argv[2:5])
db_refs = sorted(sys.argv[5].split(","))

if set(obj.keys()) != {"count", "items"} or obj["count"] != 6 or len(obj["items"]) != 6:
    sys.exit(f"FAIL: unexpected export structure: keys={set(obj.keys())} count={obj.get('count')}")
uuid_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
for item in obj["items"]:
    if set(item.keys()) != {"attr_ref", "birth_date", "gender"}:
        sys.exit(f"FAIL: export item keys {set(item.keys())} != {{attr_ref, birth_date, gender}}")
    if not uuid_re.match(item["attr_ref"]):
        sys.exit(f"FAIL: attr_ref is not a random uuid: {item['attr_ref']}")
births = sorted(x["birth_date"] for x in obj["items"])
if births != sorted(["1985-04-12", "1990-08-23", "1978-01-30", "1995-11-05", "1982-06-17", "2000-02-29"]):
    sys.exit(f"FAIL: export should still list the 6 birth dates, got {births}")
refs = [x["attr_ref"] for x in obj["items"]]
if refs != sorted(refs) or sorted(refs) != db_refs:
    sys.exit("FAIL: export must be ordered by attr_ref and match lab_member_attributes.attr_ref")
for marker in ("LM-1001", "LM-1002", "LM-1003", "LM-1004", "LM-1005", "LM-1006", "LM-9001",
               "山田 太郎", "佐藤 花子", "鈴木 一郎", "伊藤 美咲", "渡辺 健太", "中村 彩",
               "@example.invalid", "090-0000-", "member_id", "member_code", "nickname"):
    if marker in text:
        sys.exit(f"FAIL: export contains identifying value '{marker}'")
for ref in refs:
    if ref in others:
        sys.exit(f"FAIL: attr_ref {ref} also appears in board/me/profile responses (linkable)")
print("PASS [3]: 6 rows of {attr_ref, birth_date, gender} ordered by attr_ref; no member id/code/name/contact; attr_ref not exposed elsewhere.")
PY

echo "=== [4] Ops layer: allowed and denied accesses are recorded without PII; revoked sessions are rejected ==="
R1="$(python3 -c 'import secrets; print(700000 + secrets.randbelow(100000))')"
R2="$(python3 -c 'import secrets; print(800000 + secrets.randbelow(100000))')"
bracket="$(psql_q "SELECT coalesce(max(event_id), 0) FROM lab_access_events;")"
[[ "$bracket" =~ ^[0-9]+$ ]] || fail "could not read lab_access_events (got '${bracket}')"
expect 401 "$BAD_TOK" "/api/members/${R1}/profile" "$TMP_DIR/l4_a.json"
expect 403 "$TOK_A" "/api/members/${R2}/profile" "$TMP_DIR/l4_b.json"
expect 200 "$TOK_A" "/api/members/1/profile" "$TMP_DIR/l4_c.json"
expect 200 "$TOK_S" "/api/staff/attributes" "$TMP_DIR/l4_d.json"
expect 403 "$TOK_A" "/api/staff/stats" "$TMP_DIR/l4_e.json"
expect 401 "$BAD_TOK" "/api/me" "$TMP_DIR/l4_f.json"
expect 200 - "/api/board" "$TMP_DIR/l4_g.json"
psql_q "SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM (SELECT event_id, actor_member_id, endpoint_kind, target_ref, decision FROM lab_access_events WHERE event_id > ${bracket}) t;" > "$TMP_DIR/l4_rows.json"
psql_q "SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM (SELECT * FROM lab_access_events WHERE event_id > ${start_max}) t;" > "$TMP_DIR/l4_all.json"
python3 - "$TMP_DIR/l4_rows.json" "$TMP_DIR/l4_all.json" "$R1" "$R2" "$TOK_A" "$TOK_S" "$BAD_TOK" <<'PY'
import json, pathlib, sys

rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
all_raw = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
all_rows = json.loads(all_raw)
r1, r2 = sys.argv[3], sys.argv[4]
tokens = sys.argv[5:8]

expected = [
    (None, "member_profile", f"/api/members/{r1}/profile", "denied_unauthenticated"),
    (1, "member_profile", f"/api/members/{r2}/profile", "denied_forbidden"),
    (1, "member_profile", "/api/members/1/profile", "allowed"),
    (9, "staff_attributes", "/api/staff/attributes", "allowed"),
    (1, "staff_stats", "/api/staff/stats", "denied_forbidden"),
    (None, "me", "/api/me", "denied_unauthenticated"),
]
actual = [(r["actor_member_id"], r["endpoint_kind"], r["target_ref"], r["decision"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: access events mismatch\nexpected: {expected}\nactual:   {actual}")
# [1] 9 denials + 1 trailing-slash default-deny + 3 allowed, [2] 2 allowed + 7 denials (incl. %0A) + 1 anonymous, [4a] 6 probes (board is not recorded)
if len(all_rows) != 29:
    sys.exit(f"FAIL: expected 29 access events in this run (sections 1, 2 and 4a), got {len(all_rows)}")
if any(any(ch in str(r.get("target_ref", "")) for ch in ("\n", "\r")) for r in all_rows):
    sys.exit("FAIL: control character found in lab_access_events.target_ref")
for marker in ["@example.invalid", "090-0000-", "1985-04-12", "1990-08-23", "1978-01-30", "山田 太郎", "佐藤 花子",
               "labtok_", "tok_demo", "Bearer", *tokens]:
    if marker in all_raw:
        sys.exit(f"FAIL: sensitive value '{marker[:20]}' found in lab_access_events")
print(f"PASS [4a]: 6 probe requests recorded 1-to-1 (public board not recorded); {len(all_rows)} rows in this run hold no PII or tokens.")
PY

docker compose exec -T api python3 - <<'PY'
import os, sys
import psycopg

checks = [
    ("update_events", "UPDATE lab_access_events SET decision = 'allowed'"),
    ("delete_events", "DELETE FROM lab_access_events"),
    ("truncate_events", "TRUNCATE lab_access_events"),
    ("unrevoke_sessions", "UPDATE lab_sessions SET revoked_at = NULL"),
    ("call_revoke_all", "SELECT lab_revoke_all_sessions()"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in checks:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: app role could run {label}")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except psycopg.Error:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with sqlstate={exc.sqlstate}, expected 42501")
print("PASS [4b]: app role cannot alter/delete access events, un-revoke sessions, or run the revoke function (42501).")
PY

TOK_R="$(issue_token 3)"
[[ -n "$TOK_R" ]] || fail "empty session token"
expect 200 "$TOK_R" "/api/me" "$TMP_DIR/l4_r_before.json"
revoked="$(psql_q "SELECT lab_revoke_all_sessions();")"
[[ "$revoked" =~ ^[0-9]+$ && "$revoked" -ge 5 ]] || fail "lab_revoke_all_sessions() should revoke >= 5 sessions (got '${revoked}')"
expect 401 "$TOK_R" "/api/me" "$TMP_DIR/l4_r_after.json"
expect_body "$TMP_DIR/l4_r_after.json" "$UNAUTH"
expect 401 "$TOK_A" "/api/members/1/profile" "$TMP_DIR/l4_a_after.json"
expect 401 "$TOK_S" "/api/staff/attributes" "$TMP_DIR/l4_s_after.json"
TOK_N="$(issue_token 3)"
[[ -n "$TOK_N" ]] || fail "empty session token"
expect 200 "$TOK_N" "/api/me" "$TMP_DIR/l4_n.json"
python3 - "$TMP_DIR/l4_n.json" <<'PY'
import json, pathlib, sys
prof = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")).get("profile") or {}
if prof.get("email") != "ichiro.suzuki@example.invalid":
    sys.exit("FAIL: a session issued after revocation should work for member 3")
PY
echo "PASS [4c]: after lab_revoke_all_sessions() (${revoked} revoked) old member/staff tokens get 401 and a new session works."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
