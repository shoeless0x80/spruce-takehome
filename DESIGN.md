# Design: support-assisted account recovery

## Summary

We built an API that a customer support agent can use to start an account recovery, but importantly, the agent can never finish the recovery, never sees a secret, and can't choose where it goes. There are two main recovery situations we're accounting for:

- **Still has their email and phone** (for example, a forgotten password they couldn't self-serve): requires the email link + SMS code.
- **Lost their email or phone:** the recovery goes only to the one they still have, plus a clinic admin approval, a signed-in session, or a warned waiting period.

**Architecture:** A Go service backed by a Postgres database, packaged as a Docker container. It runs locally with Docker Compose and is deployed on Fly.io at https://spruce-recovery-demo.fly.dev. Postgres holds the stubbed accounts, the recoveries and the audit log, and its constraints enforce the concurrency rules (like one active recovery per account). Email and SMS are simulated with an outbox table, so nothing is actually sent.

Several of the biggest breaches in recent years started with a support agent being tricked or paid into handing over account access or data. The design leads with the idea that the people most likely to be manipulated should hold the least power.

## How it works

```mermaid
flowchart TD
    A[Agent starts recovery<br/>POST /v1/support/recoveries<br/>optional lost_channel] --> B{Guard checks<br/>self-recovery, rate limit,<br/>daily cap, cooldown}
    B -- fail --> R1[403 / 409 / 422 / 429]
    B -- pass --> L{User still has<br/>email and phone?}
    L -- yes --> C{Org admin account?}
    C -- no --> F[Link to email + code to phone]
    C -- yes --> E[Co-admin approves,<br/>or senior agent if sole admin]
    E --> F
    L -- lost one --> M[Token to remaining channel only<br/>cancel notice to BOTH channels]
    M --> N{Replace the missing factor}
    N --> N1[Org admin approves<br/>clinician / staff / admin]
    N --> N2[Confirm from a signed-in session]
    N --> N3[24h wait<br/>patient, or sole admin after senior approval]
    F --> G[User completes]
    N1 --> G
    N2 --> G
    N3 --> G
    G --> I[Completed<br/>sessions revoked, recovered channel frozen 72h]
```

Each recovery has a status that only moves forward: waiting for approval, then ready, then completed, or it ends as cancelled, expired, locked, or superseded (replaced by a newer recovery). Every update is conditional on the current status, so two simultaneous requests can't both succeed, and a finished recovery can never be used again, so a reused or stolen link does nothing. The statuses also give us the metrics around how many recoveries complete, expire, get cancelled as "this wasn't me," or lock.

### Recovery tiers

| Situation | What completing requires | Built |
| --- | --- | --- |
| Anyone with email + phone | Email link + SMS code | Yes |
| Org admin, another admin exists | Co-admin approves in-app, then link + code | Yes |
| Org admin, sole admin | Senior Spruce agent (not the initiator) approves as a second-person check, then link + code; the user still proves both channels | Yes |
| Clinician / staff / admin lost one channel | Token to remaining channel + org admin approval, or confirmation from a signed-in session | Yes |
| Patient lost one channel | Token to remaining channel + 24h wait with cancel notice to the lost channel, or confirmation from a signed-in session | Yes |
| Sole admin lost one channel | Senior agent approval (a second person, not a verification step), then a 24h wait with cancel notices to both channels; or a signed-in session | Yes |
| No phone on file | Treated as lost phone | Yes |
| Lost both channels | Practice re-verifies and re-invites (patients); 72-hour contact change with notices to the old channels (admins) | Described (Q4) |

### Invariants the code and tests enforce

1. Every status change is a single database update (`UPDATE ... WHERE status = <expected> RETURNING`). If two requests race, only one succeeds; the other gets zero rows back.
2. The agent API has no destination field and no password field. Unknown fields are rejected.
3. Completing requires both channel factors, or one channel factor plus an approval, a confirmation from a signed-in session, or a waiting period with notice to the lost channel. One channel is never enough alone.
4. A recovery completes at most once.
5. At most one active recovery per account, enforced by a partial unique index.
6. Completion bumps `credential_version`, which invalidates every existing session in the stubbed account system. In production, this would hook into Spruce's existing sign-out-everywhere on password reset.
7. Secrets are never stored or logged in readable form. Links, codes and passwords are saved only as one-way hashes.
8. Every action writes a hash-chained audit row.

Each has an attack test in `tests/` (46 tests, run with `go test -race`).

### Details worth calling out

- **Attempts are reserved before the code is compared.** Otherwise hundreds of simultaneous guesses would all be checked before the lockout kicked in. `TestConcurrentGuesses_AtMostMaxCodeComparisons` proves at most 5 comparisons happen.
- **Links come from a configured base URL, never the request `Host` header** (prevents reset-link poisoning). Tokens sit in the URL fragment, so they never reach server logs.
- **The email carries the link; the SMS carries only the code.** One channel never holds both factors.
- **A second recovery replaces the first.** If the first message never arrived, the agent just starts another, and the earlier link and code stop working. Each new recovery gets a fresh code with its own 5 guesses, so guessing doesn't add up. A cap of 3 recoveries per account per day, with both channels notified each time, stops anyone from repeatedly knocking out the real user's link.
- **Every completion failure returns the same response.** An attacker can't learn which part they got wrong.

## Q1. Who attacks account recovery, and how?

Attacks that target support agents have hit MGM, Caesars and Coinbase in recent years, and HHS warned the health sector about the same pattern in 2024. Threat actors have gone as far as bribing support agents to export customer data (Coinbase, 2025) and using AI voice cloning against health-sector help desks (HHS HC3 alert). Our starting assumption is that any single support agent can be fooled or bought.

| Attacker | How | Main defense |
| --- | --- | --- |
| Vishing crews (often with AI voice) | Impersonate the user with personal details; ask to reset and move MFA | Agent can't redirect or finish; channels on file required |
| SIM swapper | Controls the phone number | SMS code alone is not enough |
| Email takeover | Controls the inbox | Email link alone is not enough |
| Bribed or malicious agent | Mass or targeted initiations | Per-agent rate limit, no self-recovery, second approver for admins, cancel notices, audit chain |
| Compromised agent account | Uses the support console directly | Same, plus masked contact info in every response |
| Personal attacker (stalker, abusive partner, ex-employee) | Knows many personal details | Knowledge proves nothing here; channel control is the check |
| Automated abuse | Brute force; spam recoveries to harass or bury a real one | 256-bit tokens, 5-attempt lockout, account cooldown, 3 recoveries per account per day |

**Deliberately not addressed:**

- Identity proofing (document + selfie comparison)
- Deepfake detection
- Coercion of the real user
- Device and behavioral risk scoring
- Real SSO for support agents (stubbed as API keys)

The support console itself is a target (Okta's 2023 support-system breach), so agents need phishing-resistant MFA, masked PII views, and no secrets in tickets.

## Q2. The support agent's procedure

When a locked-out user contacts you, your job is to start the recovery, not to decide who they are. Spruce checks their identity by sending secrets only to the email and phone already on the account. You never need to judge whether someone sounds legitimate.

First, find the account and ask one question: do you still have access to both the email and the phone on this account? If yes, start the recovery. They'll get a link by email and a code by text, and they finish it themselves. That's it. If the link or code never shows up, have them check spam and give it a few minutes. If it still hasn't arrived, you can start a new one, and the earlier link stops working (up to 3 per day). If they get locked out after too many wrong codes, they can try again in 15 minutes.

If they've lost one of them, mark which one when you start the recovery. Spruce sends the recovery only to the one they still have and warns the lost one. Then something extra is needed, so tell them which applies. For clinicians and staff, another admin on their practice's Spruce account approves it inside Spruce. Anyone still signed in on another computer or phone can confirm it there. Otherwise, patients wait one day. If the person is their practice's only admin, escalate to a senior agent, who reviews and approves it; the one-day wait still applies.

If they've lost both, open an escalation and let them know we'll need to verify them another way, which takes longer. Patients go back to their clinic, which can re-verify and re-invite them. For a practice's only admin, we start a 72-hour contact change: the old email and phone are warned repeatedly and can cancel, and we call the practice's published number to let them know it's happening. Never use a number the caller gives you.

There are a few things you never do, no matter how reasonable the request sounds: never ask for or read back a recovery code, never change an email or phone number during the call, and never verify someone with details anyone could look up, like a date of birth or address. If a caller pushes for speed, says they're someone important, or says it's an emergency, that's a reason to slow down. "I can't do that, but here's what happens next" is always a fine answer, and if anything feels off, escalate.

## Q3. A clinician locked out 20 minutes before their first patient

If a clinician is only locked out because they forgot their password and still has their phone and email, recovery is fast and secure, and needs no human judgment. It takes a couple of minutes.

If they've lost access to their email or phone, it gets more complicated. Today that means another admin at their practice approves it inside Spruce, which takes minutes if that admin is around. So we should encourage every customer to set up a secondary Spruce admin, and we should add backup recovery codes that users save at signup. Both make restoring access fast and secure. As painful as it may be, there should be no urgent bypass. "This is an emergency" has been a consistent lever in recent breaches, and Apple, Microsoft and GitHub all refuse to let support shorten their recovery waits for the same reason.

To know whether we have the balance right, I'd track time to recovery, abandonment rate (people who give up) and escalation rate on the customer side, alongside "this wasn't me" cancellations and lockouts on the security side (Q6). If friction rises with no security benefit, we loosen; if attack signals rise, we tighten.

## Q4. Lost email or phone, or a clinic admin

The less proof someone has, the slower and more human the process gets, but it never gets weaker. There are three main user groups we're serving: clinicians and staff, patients, and clinic admins.

Anyone who still has both their email and phone can reset their password through the app or by contacting support, and both factors are still required (email link + SMS code).

If someone lost one of them, they tell the agent which one. The recovery is sent only to the one they still have, and the lost one gets a warning with a cancel link. So if an attacker is the one claiming a "lost phone," the real owner still sees it and can stop it. The missing factor is then replaced:

- **Clinicians and staff:** another clinic admin approves the recovery inside Spruce.
- **Patients:** a 24-hour wait.
- **Anyone still signed in somewhere** can confirm from that session and skip the wait or the approval.

If the locked-out person is the clinic's only admin and has lost one channel, a senior agent approves as a second person and the 24-hour wait still applies; the recovery still goes only to the channel on file. If they've lost both, the contact info has to change, and that always takes a 72-hour contact change, similar to Microsoft's: the caller provides a new email or phone, and the existing email and phone are notified every few hours for 72 hours that the contact info is changing from X to Y. The user can cancel at any time, and any sign-in to the account automatically cancels the request (like Apple). Spruce support also calls the clinic's published phone number to let them know, as a heads-up, not as verification. If the practice uses its own email domain, an automated DNS TXT check (similar to Google Workspace) could shorten the wait, since no agent can fake it. If no one cancels, the recovery link goes to the new contact.

No step here lets an agent unlock an account or change contact info on the spot. A phone call to the clinic can be socially engineered just like a help desk, so it's a notification, not a verification. Verification only comes from things an agent can't fake: a co-admin's signed-in approval, a signed-in session, an automated DNS check, or time with notices to every channel on file. Speed comes from evidence, never from pressure.

For patients who've lost both, Spruce support should direct them to their clinic, which can re-verify them in a visit and re-invite them. Spruce support should never change a patient's contact information.

After any recovery, the channel used to recover is frozen for 72 hours, so an attacker can't swap the other one too.

## Q5. Should an AI support agent initiate or approve a recovery?

An AI agent initiating a password reset is no more powerful than a self-service forgot-password reset, since secrets only go to channels already on file. AI-powered intake for missing-factor resets could streamline the ticketing process, trigger next steps, and highlight risks. But AI should only automate the non-sensitive parts of the process. It should never approve a recovery, override a step, or modify account data like contact info. We should treat ticket input from customers as attacker-controlled; if the AI reading that input has no approval power, we remove most of the prompt-injection risk. Where it does act, it should use structured actions with no free-text fields (so it can't pick a destination), its own limited credentials, the same rate limits as human agents, and full attribution in the audit log.

## Q6. Detecting abuse and responding to a takeover

I'd watch a handful of signals, each answering one question:

- **Recoveries per agent, compared to their peers.** Is one agent starting far more than everyone else? This could point to a bribed or compromised support agent.
- **"This wasn't me" cancellations.** Every click on a cancel link is a user telling us someone else started a recovery on their account.
- **Lockouts after 5 wrong codes.** A spike tells us someone is likely guessing codes.
- **What happens right after a recovery.** A new device, a data export, or an attempt to change contact info shortly after recovering is how takeovers usually show up.
- **Canary accounts.** Fake accounts nobody should ever recover. Any recovery on one pages security.

**Example:** an agent who normally starts two recoveries a shift starts nine in one evening, all lost-phone recoveries, and three of those users click "this wasn't me." That triggers an alert. Security suspends the agent's access and reviews every case they touched. For any recovery that completed, we lock the account, revoke its sessions, restore the real owner through a verified path, review the audit log and PHI access logs for that window, notify the clinic's admin, and run a HIPAA breach risk assessment. As a business associate, Spruce must notify the affected practice without unreasonable delay, and within 60 days of discovery.

## Q7. AI tooling in this challenge

I also use Claude and Cursor daily in my current role, and used both on this project. I prefer Claude for the research, ideation and planning stage. I used it to find resources describing recent attacks involving customer support, how large SaaS companies (GitHub, Google, Apple, Microsoft) handle identity recovery, and to build out the overall threat model. From that, I worked out a design spec with the attack scenarios I wanted to test for. I reviewed and tweaked Cursor's plan, and Cursor generated the code from that spec. For this document, Claude produced a first-pass outline from our planning, but I wrote the answers myself, in my own words, and used Claude to fix grammar, check technical accuracy, and clarify where needed.

The core design held up, but there was one catch worth calling out: Cursor's initial plan didn't handle concurrent code guesses. It checked each SMS code before counting the attempt, so hundreds of simultaneous guesses would all be checked before the 5-attempt lockout kicked in. The fix was to count the attempt first, so only five guesses can ever be checked.

Where I'd avoid AI in a production codebase like this: letting it make security decisions itself (those should run through deterministic checks), shipping auth or crypto code without a human expert's review, and pointing it at real customer data or PHI unless the tool is approved for that data.

For the general security of AI coding tools, I think they're a net benefit for security overall. They're good at producing secure code and following documented best practices consistently, as long as their output still goes through review and testing. For agent security, the big worry is the "lethal trifecta": an agent that can read sensitive data, is exposed to untrusted content (where a prompt injection can hide), and can send data out. With all three, a single injected instruction can exfiltrate data. So we need to limit what resources and data agents can reach. Whether agents can touch core IP or sensitive data is a business risk decision, but some safeguards aren't optional, like running local agents under an approved role with limited permissions. We should back that with education (which tools are approved), technical guardrails (approved skills, rules and managed settings), and detection across our SDLC, endpoint and cloud security programs for shadow AI or malicious agent access. The more we rely on AI coding agents, the more our SDLC (and newer agent development lifecycle processes) has to verify and validate at every step.

## From prototype to production

What's built is a working prototype, with stubs where real systems would plug in. To run it for real, I'd change:

| Prototype | Production |
| --- | --- |
| Agent API keys | SSO with WebAuthn, device posture, short sessions |
| Outbox table | Email and SMS providers, with carrier SIM-swap checks before sending codes |
| In-memory per-IP limiter, one machine | Shared limiter (Redis or the API gateway), multiple instances |
| HMAC key in a Fly secret | KMS or a secrets manager, with rotation |
| One database user | Separate migration and runtime users (least privilege) |
| Hash-chained audit table | Shipped to a SIEM and write-once storage, with alerts on the Q6 signals |

**Not built, by choice:** identity proofing, admin limited mode, the lost-both-channels paths (patient re-invite and the 72-hour contact change), backup-admin prompts, and admin recovery codes.

## Running it

See [README.md](README.md). `make test` runs the attack suite; `make demo` walks the story end to end, locally or against https://spruce-recovery-demo.fly.dev.
