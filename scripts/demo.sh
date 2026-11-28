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
PATIENT_SESSION="$(printf '%s' "$RESP" | persona_field patient credential)"
if [[ -z "$AGENT_KEY" || -z "$PATIENT_ID" || -z "$COADMIN_A_ID" || -z "$COADMIN_B_SESSION" || -z "$CLINICIAN_ID" || -z "$PATIENT_SESSION" ]]; then
  die "personas response was missing a credential"
fi

section "health"
req GET "$BASE/healthz"
expect 200 "healthz"

section "lost phone: clinician, org admin approves, email link only"
req POST "$BASE/v1/support/recoveries" \
  -H "Authorization: Bearer $AGENT_KEY" \
  -H 'Content-Type: application/json' \
  --data "{\"account_id\":\"$CLINICIAN_ID\",\"ticket_id\":\"DEMO-LOST-1\",\"reason\":\"demo clinician lost phone\",\"verification_performed\":[\"name\"],\"lost_channel\":\"phone\"}"
expect 200 "initiate clinician lost phone"
if [[ "$(json_get "$RESP" status)" != "pending_approval" ]]; then
  die "clinician lost phone status: $RESP"
fi
ok "waits for an org admin"
LOST_RID="$(json_get "$RESP" recovery_id)"
req GET "$BASE/demo/outbox?account_id=$CLINICIAN_ID" -H "X-Demo-Key: $DEMO_KEY"
expect 200 "clinician outbox before approval"
if [[ -n "$(printf '%s' "$RESP" | pick token)" || -n "$(printf '%s' "$RESP" | pick code)" ]]; then
  die "secrets were sent before approval"
fi
ok "no token before approval"
req POST "$BASE/v1/org/recoveries/$LOST_RID/approve" \
  -H "Authorization: Bearer $COADMIN_B_SESSION"
expect 200 "org admin approved lost phone"
req GET "$BASE/demo/outbox?account_id=$CLINICIAN_ID" -H "X-Demo-Key: $DEMO_KEY"
expect 200 "clinician outbox after approval"
LTOKEN="$(printf '%s' "$RESP" | pick token)"
LCODE="$(printf '%s' "$RESP" | pick code)"
if [[ -z "$LTOKEN" || -n "$LCODE" ]]; then
  die "want the email token and no SMS code"
fi
ok "email link only"
req POST "$BASE/v1/recoveries/complete" \
  -H 'Content-Type: application/json' \
  --data "{\"token\":\"$LTOKEN\",\"sms_code\":\"\",\"new_password\":\"correct-horse-battery\"}"
expect 200 "clinician completed with the email link"

section "lost phone: patient waits, then an existing session"
req POST "$BASE/v1/support/recoveries" \
  -H "Authorization: Bearer $AGENT_KEY" \
  -H 'Content-Type: application/json' \
  --data "{\"account_id\":\"$PATIENT_ID\",\"ticket_id\":\"DEMO-LOST-2\",\"reason\":\"demo patient lost phone\",\"verification_performed\":[\"name\"],\"lost_channel\":\"phone\"}"
expect 200 "initiate patient lost phone"
if [[ "$(json_get "$RESP" status)" != "pending" ]]; then
  die "patient lost phone status: $RESP"
fi
ok "patient recovery is pending through the wait"
PRID="$(json_get "$RESP" recovery_id)"
req GET "$BASE/demo/outbox?account_id=$PATIENT_ID" -H "X-Demo-Key: $DEMO_KEY"
expect 200 "patient lost-phone outbox"
PTOKEN="$(printf '%s' "$RESP" | pick token)"
PCODE="$(printf '%s' "$RESP" | pick code)"
if [[ -z "$PTOKEN" || -n "$PCODE" ]]; then
  die "want the email token and no SMS code"
fi
req POST "$BASE/v1/recoveries/complete" \
  -H 'Content-Type: application/json' \
  --data "{\"token\":\"$PTOKEN\",\"sms_code\":\"\",\"new_password\":\"river-stone-lantern\"}"
expect 400 "complete during the wait rejected"
req POST "$BASE/v1/recoveries/$PRID/confirm-session" \
  -H "Authorization: Bearer $PATIENT_SESSION"
expect 200 "existing session confirmed"
req POST "$BASE/v1/recoveries/complete" \
  -H 'Content-Type: application/json' \
  --data "{\"token\":\"$PTOKEN\",\"sms_code\":\"\",\"new_password\":\"river-stone-lantern\"}"
expect 200 "patient completed after the existing session confirmed"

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

section "resend: a second initiate replaces the first"
req POST "$BASE/v1/support/recoveries" \
  -H "Authorization: Bearer $AGENT_KEY" \
  -H 'Content-Type: application/json' \
  --data "{\"account_id\":\"$COADMIN_A_ID\",\"ticket_id\":\"DEMO-RESEND\",\"reason\":\"demo resend\",\"verification_performed\":[\"name\"]}"
expect 200 "initiate resend"
RESEND_RID="$(json_get "$RESP" recovery_id)"
req POST "$BASE/v1/org/recoveries/$RESEND_RID/approve" \
  -H "Authorization: Bearer $COADMIN_B_SESSION"
expect 200 "approve first resend"
req GET "$BASE/demo/outbox?account_id=$COADMIN_A_ID" -H "X-Demo-Key: $DEMO_KEY"
expect 200 "resend outbox"
OLD_TOKEN="$(printf '%s' "$RESP" | pick token)"
OLD_SMS="$(printf '%s' "$RESP" | pick code)"
if [[ -z "$OLD_TOKEN" || -z "$OLD_SMS" ]]; then
  die "first resend did not send both factors"
fi
req POST "$BASE/v1/support/recoveries" \
  -H "Authorization: Bearer $AGENT_KEY" \
  -H 'Content-Type: application/json' \
  --data "{\"account_id\":\"$COADMIN_A_ID\",\"ticket_id\":\"DEMO-RESEND-2\",\"reason\":\"demo resend again\",\"verification_performed\":[\"name\"]}"
expect 200 "initiate resend again"
RESEND2="$(json_get "$RESP" recovery_id)"
req POST "$BASE/v1/recoveries/complete" \
  -H 'Content-Type: application/json' \
  --data "{\"token\":\"$OLD_TOKEN\",\"sms_code\":\"$OLD_SMS\",\"new_password\":\"river-stone-lantern\"}"
expect 400 "old token rejected"
req POST "$BASE/v1/org/recoveries/$RESEND2/approve" \
  -H "Authorization: Bearer $COADMIN_B_SESSION"
expect 200 "approve replacement"
req GET "$BASE/demo/outbox?account_id=$COADMIN_A_ID" -H "X-Demo-Key: $DEMO_KEY"
expect 200 "replacement outbox"
NEW_TOKEN="$(printf '%s' "$RESP" | pick token)"
NEW_SMS="$(printf '%s' "$RESP" | pick code)"
if [[ -z "$NEW_TOKEN" || -z "$NEW_SMS" || "$NEW_TOKEN" == "$OLD_TOKEN" ]]; then
  die "replacement did not send a new token"
fi
req POST "$BASE/v1/recoveries/complete" \
  -H 'Content-Type: application/json' \
  --data "{\"token\":\"$NEW_TOKEN\",\"sms_code\":\"$NEW_SMS\",\"new_password\":\"river-stone-lantern\"}"
expect 200 "new token completed"

section "attack: brute force the SMS code"
# Completing is limited to 10 requests a minute per IP. The scenes above
# use part of that burst, so wait for it to refill before the guesses.
sleep 30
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
