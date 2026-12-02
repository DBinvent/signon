#!/usr/bin/env bash
# Copyright (c) 2024 Vladimir Krinitsyn (DBinvent.com)
#
# signon end to end: signon as a site runs it - its router served over HTTP by a process of its
# own (examples/e2e.rs `site`) on a real PostgreSQL - and a mock OIDC provider (`idp`), another
# process, whose ID tokens a sign-in verifies over HTTP before labac maps the person's groups.
# GitHub Actions runs it (.github/workflows/e2e.yml) with the program built for line coverage; by
# hand: `cargo build --example e2e --features labac`, then SIGNON_E2E_DB=postgres://.../signon_e2e
# e2e/run.sh (curl, openssl, python3; the database is made when missing).
#
# ## What is asserted
#
# H1 HTTP sign-in: POST /account/login takes the account's password and sets the session cookie;
#    GET /account/me with it says the account and its role; a wrong password is 401; a request
#    from a foreign Origin is 403; /account/sessions lists the session; after /account/logout
#    the cookie is no session
# O1 OIDC: an ID token from the provider, verified by its keys (ES256), its issuer, audience and
#    time; one issued to another audience is refused
# O2 labac: the provider's group mapped to the labac group, and its level on the approval scale
#    (view 1 .. override 6): approvers approve and do not veto, officers veto and do not override,
#    the board overrides on every queue, requesters see nothing
# O3 a later sign-in with another group remaps the person: the new group's level, the old gone,
#    the subject's version bumped
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
BIN="${SIGNON_E2E_BIN:-$ROOT/target/debug/examples/e2e}"
DB="${SIGNON_E2E_DB:?SIGNON_E2E_DB: a PostgreSQL database url for the site, made when missing}"
WORK="${E2E_WORK:-$(mktemp -d /tmp/signon-e2e.XXXXXX)}"
SITE=127.0.0.1:18090
IDP=127.0.0.1:18091
LOGIN_EMAIL=ann@e2e.example
LOGIN_PASSWORD="a long enough e2e password 2026"   # examples/e2e.rs LOGIN
mkdir -p "$WORK"

PASS=0; FAIL=0
ok() { PASS=$((PASS + 1)); echo "  ok   $*"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $*"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: expected [$2], got [$3]"; fi; }
summary() { echo "== e2e: $PASS passed, $FAIL failed"; [ "$FAIL" = 0 ]; exit $?; }
PS=""; PI=""
stop_pid() {
	[ -n "$1" ] || return 0
	kill -TERM "$1" 2>/dev/null || return 0
	for _ in $(seq 1 100); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.1; done
	kill -KILL "$1" 2>/dev/null
}
finish() {
	stop_pid "$PS"; stop_pid "$PI"
	if [ "$FAIL" -gt 0 ]; then for f in "$WORK"/*.log; do [ -f "$f" ] && { echo "-- $f (tail)"; tail -20 "$f"; }; done; fi
}
trap finish EXIT
up() { for _ in $(seq 1 100); do curl -s -o /dev/null "http://$1$2" && return 0; sleep 0.2; done; return 1; }
js() { python3 -c 'import json, sys
v = json.load(sys.stdin)
for k in sys.argv[1].split("."):
    v = v[k] if isinstance(v, dict) else v[int(k)]
print(json.dumps(v) if isinstance(v, (list, dict, bool)) or v is None else v)' "$1"; }

echo "== signon e2e: work in $WORK"
# the database, made when missing
base="${DB%/*}"; name="${DB##*/}"; name="${name%%\?*}"
[ "$(psql "$base/postgres" -tAc "select count(*) from pg_database where datname = '$name'" 2>/dev/null)" = 1 ] \
	|| psql "$base/postgres" -qc "create database $name" >/dev/null || { bad "no database $name"; summary; }

# the provider's key: made here, as the unit tests make theirs (src/fixture_keys.rs) - none is
# kept in the repository
openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkcs8 -topk8 -nocrypt -out "$WORK/idp.pem" 2>/dev/null
read -r X Y < <(openssl ec -in "$WORK/idp.pem" -pubout -outform DER 2>/dev/null | tail -c 64 | python3 -c '
import base64, sys
b = sys.stdin.buffer.read()
e = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
print(e(b[:32]), e(b[32:]))')
[ -n "${Y:-}" ] || { bad "the provider's key could not be made"; summary; }

"$BIN" idp --listen "$IDP" --key "$WORK/idp.pem" --x "$X" --y "$Y" >"$WORK/idp.log" 2>&1 &
PI=$!
"$BIN" setup --db "$DB" >"$WORK/setup.log" 2>&1 || { bad "setup: $(tail -2 "$WORK/setup.log")"; summary; }
"$BIN" site --db "$DB" --listen "$SITE" >"$WORK/site.log" 2>&1 &
PS=$!
up "$SITE" /account/oauth || { bad "the site did not come up: $(tail -3 "$WORK/site.log" | tr '\n' ' ')"; summary; }
up "$IDP" /jwks.json || { bad "the provider did not come up"; summary; }
ok "the site and the provider are up"

# ── H1 HTTP ─────────────────────────────────────────────────────────────────
post() { # post <path> <json> [extra curl args...]: the status code; headers to $WORK/h, body to $WORK/b
	local p="$1" d="$2"; shift 2
	curl -s -o "$WORK/b" -D "$WORK/h" -w '%{http_code}' -X POST -H 'Content-Type: application/json' "$@" --data "$d" "http://$SITE/account$p"
}
gett() { local path="$1"; shift; curl -s -o "$WORK/b" -w '%{http_code}' "$@" "http://$SITE/account$path"; }   # gett <path> [its args...]
check "H1 a wrong password is refused" "401" "$(post /login "{\"email\":\"$LOGIN_EMAIL\",\"password\":\"not it at all 123\"}")"
check "H1 a login from a foreign Origin is refused" "403" \
	"$(post /login "{\"email\":\"$LOGIN_EMAIL\",\"password\":\"$LOGIN_PASSWORD\"}" -H 'Origin: http://evil.example')"
check "H1 the account's password signs it in" "200" "$(post /login "{\"email\":\"$LOGIN_EMAIL\",\"password\":\"$LOGIN_PASSWORD\"}")"
COOKIE="$(grep -i '^set-cookie:' "$WORK/h" | sed -E 's/^[Ss]et-[Cc]ookie: *([^;]*).*/\1/' | tr -d '\r' | paste -sd ';' -)"
[ -n "$COOKIE" ] && ok "H1 ...and sets the session cookie" || bad "H1 no Set-Cookie on the login"
check "H1 /me with the cookie answers" "200" "$(curl -s -o "$WORK/b" -w '%{http_code}' -H "Cookie: $COOKIE" "http://$SITE/account/me")"
grep -q "$LOGIN_EMAIL" "$WORK/b" && ok "H1 ...naming the account" || bad "H1 /me: $(head -c 300 "$WORK/b")"
grep -q 'requester' "$WORK/b" && ok "H1 ...and its role" || bad "H1 /me names no role requester: $(head -c 300 "$WORK/b")"
check "H1 /sessions lists the session" "200" "$(curl -s -o "$WORK/b" -w '%{http_code}' -H "Cookie: $COOKIE" "http://$SITE/account/sessions")"
check "H1 /me without a cookie is 401" "401" "$(gett /me)"
check "H1 logout" "200" "$(post /logout '{}' -H "Cookie: $COOKIE")"
check "H1 after the logout the cookie is no session" "401" "$(curl -s -o /dev/null -w '%{http_code}' -H "Cookie: $COOKIE" "http://$SITE/account/me")"

# ── O1 .. O3 OIDC and labac ─────────────────────────────────────────────────
si() { "$BIN" signin "$1" --db "$DB" --idp "http://$IDP" --groups "$2" "${@:3}" 2>"$WORK/signin.err"; }
o="$(si ann approvers)"
check "O1 ann's ID token verified, ann in the group approvers" '["approvers"]' "$(js groups <<< "$o")"
check "O2 approvers approve the queue" "true" "$(js can.approve <<< "$o")"
check "O2 ...and do not veto" "false" "$(js can.veto <<< "$o")"
V1="$(js version <<< "$o")"
o="$(si vic officers)"
check "O2 officers veto" "true" "$(js can.veto <<< "$o")"
check "O2 ...and do not override" "false" "$(js can.override <<< "$o")"
o="$(si bea board)"
check "O2 the board overrides" "true" "$(js can.override <<< "$o")"
check "O2 ...on every queue (another one viewed)" "true" "$(js other_queue_view <<< "$o")"
o="$(si pat requesters)"
check "O2 requesters see nothing of the queue" "false" "$(js can.view <<< "$o")"
o="$(si ann reviewers)"
check "O3 ann again, now in reviewers: remapped" '["reviewers"]' "$(js groups <<< "$o")"
check "O3 ...recommends" "true" "$(js can.recommend <<< "$o")"
check "O3 ...and approves no more" "false" "$(js can.approve <<< "$o")"
[ "$(js version <<< "$o")" -gt "${V1:-0}" ] 2>/dev/null && ok "O3 ...the subject's version bumped ($V1 -> $(js version <<< "$o"))" \
	|| bad "O3 the version did not grow: $V1 -> $(js version <<< "$o")"
if si eve approvers --aud someone-else >/dev/null; then bad "O1 a token issued to another audience was taken"
else grep -q 'refused' "$WORK/signin.err" && ok "O1 a token issued to another audience is refused" || bad "O1 another audience: $(cat "$WORK/signin.err")"; fi
summary
