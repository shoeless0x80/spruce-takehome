# Support-assisted account recovery

A support agent starts a recovery. The account holder finishes it with the link in the email and the code sent to the phone on file, then sets a new password. A second org admin, or a senior agent, has to approve first when the account is an org admin. See [DESIGN.md](DESIGN.md).

## Run locally

```bash
docker compose up --build -d
make test
make demo
```

`make demo` calls `http://localhost:8080`. The local demo key is `local-demo-key-not-for-production`.

## Hosted demo

https://spruce-recovery-demo.fly.dev

The demo key is provided separately.

```bash
DEMO_KEY='<demo key>' ./scripts/demo.sh https://spruce-recovery-demo.fly.dev
```

## Endpoints

| Method | Path | Caller | Purpose |
|---|---|---|---|
| GET | `/healthz` | anyone | database is reachable |
| POST | `/v1/support/recoveries` | agent | start a recovery and replace any active one; optional `lost_channel` of `phone` or `email` |
| POST | `/v1/support/recoveries/{id}/approve` | senior agent | approve a sole-admin recovery |
| GET | `/v1/org/recoveries` | org admin | list pending approvals in the caller's org |
| POST | `/v1/org/recoveries/{id}/approve` | org admin | approve a co-admin recovery |
| POST | `/v1/recoveries/{id}/confirm-session` | signed-in account | an existing session of that account satisfies a lost-channel recovery |
| POST | `/v1/recoveries/complete` | link holder | email token plus SMS code, or the one remaining-channel token once a lost-channel recovery is open |
| POST | `/v1/recoveries/cancel` | link holder | cancel with the cancel token |
| PATCH | `/v1/accounts/me/contact` | signed-in user | refused during the post-recovery hold |
| GET | `/recover` | browser | password form; token stays in the URL fragment |
| GET | `/cancel` | browser | cancel form; token stays in the URL fragment |
| GET | `/demo/outbox` | demo key | messages for one account, including the token and code |
| GET | `/demo/personas` | demo key | credentials derived from the demo key |
| POST | `/demo/reset` | demo key | rebuild the fake dataset |

## Deploy

`fly deploy --ha=false` keeps a single machine. The IP limiter lives in that process; a second machine would be a second budget.

Secrets, by name: `DATABASE_URL`, `RECOVERY_HMAC_KEY`, `DEMO_MODE`, `DEMO_KEY`, `ENV`, `PUBLIC_BASE_URL`, `TRUST_PROXY`.

The public demo is fake data, registered only when `DEMO_MODE` is on and the request presents the demo key.
