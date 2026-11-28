# Support-assisted account recovery

A Spruce support agent can start an account recovery but can never finish it, see a secret, or choose where it goes. The user finishes with the link sent to their email and the code sent to their phone. If they've lost one of those, the recovery goes only to the one they still have, plus an admin approval, a signed-in session, or a waiting period. Go service, Postgres, Docker, deployed on Fly.io. The written portion is in [DESIGN.md](DESIGN.md).

Email and SMS are simulated: messages land in an outbox table that the demo reads, so nothing is actually sent. All data is fake.

## Try the hosted demo (no setup)

Needs `bash`, `curl` and `python3`.

```bash
git clone https://github.com/shoeless0x80/spruce-takehome.git && cd spruce-takehome
DEMO_KEY='<demo key from my email>' ./scripts/demo.sh https://spruce-recovery-demo.fly.dev
```

The first request after a quiet period can take a few seconds while the app and database wake up.

## Run it locally

Needs Docker, Go 1.23+ and `make`. No key needed.

```bash
docker compose up --build -d   # app on http://localhost:8080 + Postgres
make test                      # attack tests, with the race detector
make demo                      # the scripted walkthrough below
```

## What the demo shows

Each scene prints `ok` or `FAIL` for every step:

1. **Lost phone, clinician:** nothing is sent until an org admin approves, then only the email link.
2. **Lost phone, patient:** completing during the wait fails; confirming from a signed-in session unlocks it.
3. **Happy path:** email link + SMS code completes the recovery.
4. **Replay attack:** the same link can't be used twice.
5. **Admin approval:** no link or code goes out until a co-admin approves.
6. **Resend:** a second request replaces the first; the old link stops working.
7. **Brute force:** 5 wrong codes lock it; the right code afterward still fails.
8. **Agent redirect attempt:** an agent trying to add an `email` field is rejected.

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
