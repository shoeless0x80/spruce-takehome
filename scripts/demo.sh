#!/usr/bin/env bash
# Fake-data demo. Requires curl and python3. The only secret is DEMO_KEY.
# Credentials are fetched from GET /demo/personas. Bash 3.2 is enough.
set -euo pipefail

BASE="${1:-}"
if [[ -z "$BASE" ]]; then
  echo "usage: scripts/demo.sh BASE_URL" >&2
  exit 1
fi
BASE="${BASE%/}"

if [[ -z "${DEMO_KEY:-}" ]]; then
  echo "missing DEMO_KEY" >&2
  exit 1
fi

section() { printf '\n== %s\n' "$1"; }
ok() { printf '  ok   %s\n' "$1"; }
die() { printf '  FAIL %s\n' "$1" >&2; exit 1; }

req() {
  local method="$1" url="$2"
  shift 2
  local tmp
  tmp="$(mktemp)"
  CODE="$(curl -sS -o "$tmp" -w '%{http_code}' -X "$method" "$url" "$@")" || {
    rm -f "$tmp"
    die "curl $method $url"
  }
  RESP="$(cat "$tmp")"
  rm -f "$tmp"
}

expect() {
  local want="$1" label="$2"
  if [[ "$CODE" == "$want" ]]; then
    ok "$label ($CODE)"
  else
    die "$label: HTTP $CODE body $RESP"
  fi
}

# Prints the latest email token or SMS code from an outbox response on stdin.
pick() {
  python3 -c '
import json, sys
data = json.load(sys.stdin)
token = ""
code = ""
for m in data.get("messages", []):
    p = m.get("payload") or {}
    if isinstance(p, str):
        p = json.loads(p)
    if p.get("token"):
        token = p["token"]
    if p.get("code"):
        code = p["code"]
print({"token": token, "code": code}[sys.argv[1]])
' "$1"
}

json_get() {
  python3 -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$1" "$2"
}

persona_field() {
  python3 -c '
import json, sys
rows = json.load(sys.stdin)
name, key = sys.argv[1], sys.argv[2]
for row in rows:
    if row.get("name") == name:
        print(row.get(key) or "")
        raise SystemExit
raise SystemExit("missing persona " + name)
' "$1" "$2"
}

section "reset and personas"
req POST "$BASE/demo/reset" -H "X-Demo-Key: $DEMO_KEY"
expect 200 "reset demo"
req GET "$BASE/demo/personas" -H "X-Demo-Key: $DEMO_KEY"
expect 200 "personas"
AGENT_KEY="$(printf '%s' "$RESP" | persona_field agent credential)"
PATIENT_ID="$(printf '%s' "$RESP" | persona_field patient account_id)"
COADMIN_A_ID="$(printf '%s' "$RESP" | persona_field coadmin_a account_id)"
COADMIN_B_SESSION="$(printf '%s' "$RESP" | persona_field coadmin_b credential)"
CLINICIAN_ID="$(printf '%s' "$RESP" | persona_field clinician account_id)"
if [[ -z "$AGENT_KEY" || -z "$PATIENT_ID" || -z "$COADMIN_A_ID" || -z "$COADMIN_B_SESSION" || -z "$CLINICIAN_ID" ]]; then
  die "personas response was missing a credential"
fi

section "health"
req GET "$BASE/healthz"
expect 200 "healthz"

section "happy path: patient recovery"
req POST "$BASE/v1/support/recoveries" \
  -H "Authorization: Bearer $AGENT_KEY" \
  -H 'Content-Type: application/json' \
  --data "{\"account_id\":\"$PATIENT_ID\",\"ticket_id\":\"DEMO-1\",\"reason\":\"demo caller confirmed identity\",\"verification_performed\":[\"name\",\"dob\"]}"
expect 200 "initiate patient"
RID="$(json_get "$RESP" recovery_id)"
case "$RESP" in
  *"@example.test"*|*"555"*) die "initiate response leaked contact: $RESP" ;;
esac
ok "response has no full contact"

req GET "$BASE/demo/outbox?account_id=$PATIENT_ID" -H "X-Demo-Key: $DEMO_KEY"
expect 200 "read outbox"
TOKEN="$(printf '%s' "$RESP" | pick token)"
SMS="$(printf '%s' "$RESP" | pick code)"
if [[ -z "$TOKEN" || -z "$SMS" ]]; then
  die "outbox did not contain an email token and an SMS code"
fi
ok "read email token and SMS code from the outbox"

req POST "$BASE/v1/recoveries/complete" \
  -H 'Content-Type: application/json' \
  --data "{\"token\":\"$TOKEN\",\"sms_code\":\"$SMS\",\"new_password\":\"correct-horse-battery\"}"
expect 200 "complete with both factors"

section "attack: replay the same token"
req POST "$BASE/v1/recoveries/complete" \
  -H 'Content-Type: application/json' \
  --data "{\"token\":\"$TOKEN\",\"sms_code\":\"$SMS\",\"new_password\":\"correct-horse-battery\"}"
expect 400 "replay rejected"

section "admin approval path"
req POST "$BASE/v1/support/recoveries" \
  -H "Authorization: Bearer $AGENT_KEY" \
  -H 'Content-Type: application/json' \
  --data "{\"account_id\":\"$COADMIN_A_ID\",\"ticket_id\":\"DEMO-2\",\"reason\":\"demo co-admin recovery\",\"verification_performed\":[\"name\"]}"
expect 200 "initiate co-admin"
ADMIN_RID="$(json_get "$RESP" recovery_id)"
req GET "$BASE/demo/outbox?account_id=$COADMIN_A_ID" -H "X-Demo-Key: $DEMO_KEY"
expect 200 "outbox before approval"
BTOKEN="$(printf '%s' "$RESP" | pick token)"
BSMS="$(printf '%s' "$RESP" | pick code)"
if [[ -n "$BTOKEN" || -n "$BSMS" ]]; then
  die "secrets were sent before approval"
fi
ok "no email token or SMS code before approval"

req POST "$BASE/v1/org/recoveries/$ADMIN_RID/approve" \
  -H "Authorization: Bearer $COADMIN_B_SESSION"
expect 200 "co-admin approved"
req GET "$BASE/demo/outbox?account_id=$COADMIN_A_ID" -H "X-Demo-Key: $DEMO_KEY"
expect 200 "outbox after approval"
ATOKEN="$(printf '%s' "$RESP" | pick token)"
ASMS="$(printf '%s' "$RESP" | pick code)"
if [[ -z "$ATOKEN" || -z "$ASMS" ]]; then
  die "approval did not send both factors"
fi
ok "both factors sent only after approval"
req POST "$BASE/v1/recoveries/complete" \
  -H 'Content-Type: application/json' \
  --data "{\"token\":\"$ATOKEN\",\"sms_code\":\"$ASMS\",\"new_password\":\"purple-monkey-dishwasher\"}"
expect 200 "co-admin recovery completed"

section "attack: brute force the SMS code"
req POST "$BASE/v1/support/recoveries" \
  -H "Authorization: Bearer $AGENT_KEY" \
  -H 'Content-Type: application/json' \
  --data "{\"account_id\":\"$CLINICIAN_ID\",\"ticket_id\":\"DEMO-3\",\"reason\":\"demo brute force\",\"verification_performed\":[\"name\"]}"
expect 200 "initiate clinician"
req GET "$BASE/demo/outbox?account_id=$CLINICIAN_ID" -H "X-Demo-Key: $DEMO_KEY"
expect 200 "clinician outbox"
CTOKEN="$(printf '%s' "$RESP" | pick token)"
CSMS="$(printf '%s' "$RESP" | pick code)"
WRONG="00000000"
if [[ "$WRONG" == "$CSMS" ]]; then WRONG="11111111"; fi
for i in 1 2 3 4 5; do
  req POST "$BASE/v1/recoveries/complete" \
    -H 'Content-Type: application/json' \
    --data "{\"token\":\"$CTOKEN\",\"sms_code\":\"$WRONG\",\"new_password\":\"correct-horse-battery\"}"
  expect 400 "wrong code $i"
done
req POST "$BASE/v1/recoveries/complete" \
  -H 'Content-Type: application/json' \
  --data "{\"token\":\"$CTOKEN\",\"sms_code\":\"$CSMS\",\"new_password\":\"correct-horse-battery\"}"
expect 400 "correct code after lock rejected"

section "attack: agent tries to choose the destination"
req POST "$BASE/v1/support/recoveries" \
  -H "Authorization: Bearer $AGENT_KEY" \
  -H 'Content-Type: application/json' \
  --data "{\"account_id\":\"$PATIENT_ID\",\"ticket_id\":\"DEMO-4\",\"reason\":\"redirect\",\"verification_performed\":[],\"email\":\"evil@example.test\"}"
expect 400 "extra email field rejected"

printf '\n== demo finished\n'
printf '  patient recovery %s\n' "$RID"
printf '  co-admin recovery %s\n' "$ADMIN_RID"
