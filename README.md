# Support-assisted account recovery

A small Go service for Spruce-style account recovery. A support agent starts a recovery. The account holder finishes it by presenting an email link and an SMS code, then sets a new password. Clinic admins and senior agents approve some of those requests first.

This tree does not include a design write-up.

## Run locally

Docker and Go 1.23 or newer.

```bash
docker compose up --build
```

In another shell, with the server up:

```bash
make demo
```

`make demo` resets the fake dataset through the API and runs the script. The only secret is the demo key, `local-demo-key-not-for-production`.

`make test` starts Postgres if it is not already up and runs `go test -race ./...`. `make lint` is `go vet ./...`. `make fmt` is `gofmt`.

The compose app runs with `ENV=dev`, so a missing `RECOVERY_HMAC_KEY` becomes a dev-only default that the process logs at startup. That default will not boot when `ENV` is anything else.

Seed data is fake: `@example.test` addresses and `555` phone numbers. Reset replaces that dataset and starts the audit chain over.

## Demo

A reviewer needs the URL and one key.

- Local: `http://localhost:8080/demo` and `local-demo-key-not-for-production`
- After a Fly deploy: `https://<app>.fly.dev/demo` and the `DEMO_KEY` you set

Open `/demo`, enter the key, and click Load demo. Reset demo rebuilds the fake accounts if a previous run left one in progress. Act as Support agent to start a recovery for the Patient, open the email link from the inbox, and type the SMS code shown there. Act as Co-admin B to approve a recovery started for Co-admin A.

```bash
make test
make demo
```

`make demo` needs the server running. It uses the same demo key and prints the result of the happy path, the co-admin approval, a replay, a five-guess lock, and an attempt to choose the destination.

## Public URL

This workspace has not been deployed. After the Fly commands below, the app is at:

```text
https://<the app name in fly.toml>.fly.dev
```

The name in `fly.toml` is a placeholder. Change it if it is already taken, then use that host.

Local demo key, for compose only: `local-demo-key-not-for-production`. Persona credentials are derived from that key and are not stored in plaintext.

## curl

`BASE` is `http://localhost:8080` or the Fly hostname. `DEMO_KEY` is the local value above, or the Fly secret. Agent keys and session tokens come from `GET /demo/personas` with `X-Demo-Key`. They are not written to disk.

```bash
curl -sS "$BASE/healthz"
```

```bash
curl -sS -X POST "$BASE/v1/support/recoveries" \
  -H "Authorization: Bearer $AGENT_KEY" \
  -H 'Content-Type: application/json' \
  -d "{\"account_id\":\"$PATIENT_ID\",\"ticket_id\":\"T-1\",\"reason\":\"caller confirmed name and date of birth\",\"verification_performed\":[\"name\",\"dob\"]}"
```

```bash
curl -sS "$BASE/demo/outbox?account_id=$PATIENT_ID" \
  -H "X-Demo-Key: $DEMO_KEY"
```

```bash
curl -sS -X POST "$BASE/v1/recoveries/complete" \
  -H 'Content-Type: application/json' \
  -d '{"token":"<email token>","sms_code":"<sms code>","new_password":"correct-horse-battery"}'
```

```bash
curl -sS -X POST "$BASE/v1/recoveries/cancel" \
  -H 'Content-Type: application/json' \
  -d '{"cancel_token":"<cancel token from the outbox>"}'
```

```bash
curl -sS -X POST "$BASE/v1/support/recoveries/$RECOVERY_ID/approve" \
  -H "Authorization: Bearer $SENIOR_AGENT_KEY"
```

```bash
curl -sS "$BASE/v1/org/recoveries" \
  -H "Authorization: Bearer $COADMIN_B_SESSION"
```

```bash
curl -sS -X POST "$BASE/v1/org/recoveries/$RECOVERY_ID/approve" \
  -H "Authorization: Bearer $COADMIN_B_SESSION"
```

```bash
curl -sS -X PATCH "$BASE/v1/accounts/me/contact" \
  -H "Authorization: Bearer $PATIENT_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{"email":"other@example.test"}'
```

An account with no phone (`CLINICIAN_NO_PHONE_ID`) returns `422 {"status":"needs_escalation"}`. The service does not fall back to email alone.

## A public recovery demo is attack surface

`/demo/outbox` returns the email token, the SMS code, and the cancel link. That is enough to take over any seeded account. `/demo`, `/demo/accounts`, and `/demo/outbox` are registered only when `DEMO_MODE=true`. With the flag off those paths are not registered. The request must send `X-Demo-Key`, compared as SHA-256 digests so a short guess does not return early. The response is limited to the `account_id` query. Completing a recovery is still limited per IP, in this process only, and five wrong codes lock that recovery.

Do not put real patients, real staff, or a real `RECOVERY_HMAC_KEY` behind a published demo key. The local key above is for compose. On Fly, set a different `DEMO_KEY` and treat anyone who has it as able to read the fake outbox.

The IP limiter is in memory. `fly scale count 1` keeps that honest. A second machine would be a second budget.

## Deploy

These commands create a Fly app and a Managed Postgres cluster. They are not run from this repo. The Developer plan is `dev-256` ($4 per 30 days, billed while the cluster exists, including while it is paused). Postgres 16 matches this service. `lax` is the region for both.

```bash
# Edit the app name in fly.toml first.
fly apps create spruce-recovery-demo
fly mpg create --name spruce-recovery-db --region lax --plan dev-256 --pg-major-version 16
fly mpg list
fly mpg attach <cluster-id> -a spruce-recovery-demo
```

`fly mpg attach` sets `DATABASE_URL`. On the Developer plan that URL is a direct Postgres connection. Keep it. A pooled URL would break the advisory locks this service uses for the audit chain and the agent rate limit. The pool in the process is capped at 10 connections; the plan allows 20.

```bash
fly secrets set -a spruce-recovery-demo \
  ENV=prod \
  RECOVERY_HMAC_KEY="$(openssl rand -base64 32)" \
  DEMO_MODE=true \
  DEMO_KEY="$(openssl rand -base64 24)" \
  PUBLIC_BASE_URL="https://spruce-recovery-demo.fly.dev" \
  TRUST_PROXY=fly
fly deploy
fly scale count 1 -a spruce-recovery-demo
```

The image is the API server only. Seed from a laptop, through the proxy, and only against this empty demo database:

```bash
fly mpg proxy <cluster-id>
```

That listens on `127.0.0.1:16380`. Take the user, password, and database from the `DATABASE_URL` that attach printed, and point the host at the proxy:

```bash
DEMO_KEY='the-fly-demo-key' DATABASE_URL='postgres://USER:PASSWORD@127.0.0.1:16380/DATABASE?sslmode=disable' go run ./cmd/seed
```

The developer-plan database pauses after 15 minutes with no connections. The process retries its first connection for about 90 seconds so a cold start can wake it. `/healthz` does not pass until that connection works. `fly.toml` gives the check two minutes of grace for that wake.
