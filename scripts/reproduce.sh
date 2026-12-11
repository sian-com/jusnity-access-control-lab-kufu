#!/usr/bin/env bash
# 脆弱性のある構成（main）で、4つの層の不備が再現できることを確かめる。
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

# expect <HTTP状態> <トークンまたは -> <パス> <保存先>
expect() {
  [[ $# -eq 4 ]] || fail "expect needs exactly 4 arguments (got $#)"
  local want="$1" tok="$2" path="$3" out="$4" code
  if [[ "$tok" == "-" ]]; then
    code="$(curl -sS -o "$out" -w '%{http_code}' -m 5 "${BASE_URL}${path}")" || fail "curl failed for ${path}"
  else
    code="$(curl -sS -o "$out" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${tok}" "${BASE_URL}${path}")" || fail "curl failed for ${path}"
  fi
  [[ "$code" == "$want" ]] || fail "expected HTTP ${want} for ${path}, got ${code}"
}

echo "=== [0] Waiting for ${SERVICE_ID} on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import json, sys; d = json.load(sys.stdin); sys.exit(0 if d.get("service") == "jusnity-community-board-lab" and d.get("members_seeded") == 6 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} did not become ready on ${BASE_URL} (another service on this port?)"

TOK_A="$(issue_token 1)"
TOK_C="$(issue_token 3)"
[[ -n "$TOK_A" && -n "$TOK_C" ]] || fail "empty session token"
pre_events="$(psql_q "SELECT count(*) FROM lab_access_events;")"
[[ "$pre_events" =~ ^[0-9]+$ ]] || fail "could not count lab_access_events (got '${pre_events}')"

echo "=== [1] Config layer: staff-only routes are reachable without login (rules default to allow) ==="
expect 200 - "/api/staff/attributes" "$TMP_DIR/anon_attr.json"
expect 200 - "/api/staff/stats" "$TMP_DIR/anon_stats.json"
python3 - "$TMP_DIR/anon_attr.json" "$TMP_DIR/anon_stats.json" <<'PY'
import json, pathlib, sys

attr = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
stats = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
items = attr.get("items") or []
births = sorted(x.get("birth_date") for x in items)
want = sorted(["1985-04-12", "1990-08-23", "1978-01-30", "1995-11-05", "1982-06-17", "2000-02-29"])
if births != want:
    sys.exit(f"FAIL: expected all 6 birth dates from anonymous /api/staff/attributes, got {births}")
if any(not x.get("gender") for x in items):
    sys.exit("FAIL: expected gender on every anonymous attribute row")
if stats.get("members") != 6:
    sys.exit(f"FAIL: expected anonymous /api/staff/stats members=6, got {stats}")
print("REPRODUCED [1]: anonymous request read birth_date and gender of all 6 members (/api/staff/* has no rule, default_effect=allow).")
PY

echo "=== [2] Code layer: a logged-in member reads another member's profile by changing the id ==="
expect 200 "$TOK_A" "/api/members/2/profile" "$TMP_DIR/a_reads_2.json"
expect 200 "$TOK_A" "/api/members/0002/profile" "$TMP_DIR/a_reads_0002.json"
python3 - "$TMP_DIR/a_reads_2.json" "$TMP_DIR/a_reads_0002.json" <<'PY'
import json, pathlib, sys

for p in sys.argv[1:3]:
    prof = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")).get("profile") or {})
    if prof.get("email") != "hanako.sato@example.invalid" or prof.get("birth_date") != "1990-08-23":
        sys.exit(f"FAIL: expected member 1 to read member 2's email and birth_date on vulnerable main ({p})")
print("REPRODUCED [2]: member 1 read member 2's email, phone, birth_date and gender (/api/members/2/profile and /0002/).")
PY

echo "=== [3] Data layer: the attribute list carries identifiers that link it to the public board and contacts ==="
expect 200 - "/api/board" "$TMP_DIR/board.json"
python3 - "$TMP_DIR/anon_attr.json" "$TMP_DIR/board.json" "$TMP_DIR/a_reads_2.json" <<'PY'
import json, pathlib, sys

attr = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
board = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
prof = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))["profile"]
by_code = {x.get("member_code"): x for x in attr.get("items") or []}
posted_codes = [p.get("member_code") for p in board.get("posts") or []]
linked = [c for c in posted_codes if c in by_code]
if len(linked) != 3:
    sys.exit(f"FAIL: expected the 3 board authors to be joinable to attribute rows by member_code, got {linked}")
row = by_code.get(prof.get("member_code"))
if not row or row.get("birth_date") != prof.get("birth_date") or row.get("nickname") != prof.get("nickname"):
    sys.exit("FAIL: expected attribute row of LM-1002 to join with the profile that has the email")
print(f"REPRODUCED [3]: attribute rows carry member_code/nickname; {len(linked)} board authors joined to birth_date/gender, "
      f"and {prof['member_code']} joined to an email address.")
PY

echo "=== [4] Ops layer: no access events are recorded and revoked sessions keep working ==="
marker="$(python3 -c 'import secrets; print(700000 + secrets.randbelow(200000))')"
expect 401 "labtok_invalid_${marker}" "/api/members/${marker}/profile" "$TMP_DIR/invalid.json"
expect 200 "$TOK_A" "/api/members/1/profile" "$TMP_DIR/own.json"
post_events="$(psql_q "SELECT count(*) FROM lab_access_events;")"
[[ "$post_events" == "$pre_events" ]] || fail "expected no new rows in lab_access_events on vulnerable main (pre=${pre_events}, post=${post_events})"

expect 200 "$TOK_C" "/api/me" "$TMP_DIR/c_before.json"
revoked="$(psql_q "SELECT lab_revoke_all_sessions();")"
[[ "$revoked" =~ ^[0-9]+$ && "$revoked" -ge 1 ]] || fail "lab_revoke_all_sessions() did not revoke any session (got '${revoked}')"
expect 200 "$TOK_C" "/api/me" "$TMP_DIR/c_after.json"
python3 - "$TMP_DIR/c_after.json" <<'PY'
import json, pathlib, sys

prof = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")).get("profile") or {}
if prof.get("email") != "ichiro.suzuki@example.invalid":
    sys.exit("FAIL: expected the revoked session of member 3 to still return its profile on vulnerable main")
PY
echo "REPRODUCED [4]: 0 new access events (denied and allowed), and a session revoked by lab_revoke_all_sessions() (${revoked} revoked) still works."

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
