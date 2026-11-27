-- Support-assisted account recovery.
--
-- Email tokens and cancel tokens are stored as SHA-256 only. The SMS code is
-- stored as an HMAC under a server key: the code is only 8 digits, so a bare
-- hash would be offline-guessable if the database leaked. The outbox is the
-- simulated delivery channel and the only place plaintext secrets are written.

CREATE TABLE orgs (
    id   uuid PRIMARY KEY,
    name text NOT NULL
);

CREATE TABLE accounts (
    id                    uuid PRIMARY KEY,
    org_id                uuid NULL REFERENCES orgs (id),
    role                  text NOT NULL CHECK (role IN ('patient', 'clinician', 'staff', 'org_admin')),
    email                 text NOT NULL,
    phone                 text NULL,
    password_hash         text NULL,
    credential_version    int  NOT NULL DEFAULT 1,
    sensitive_hold_until  timestamptz NULL,
    -- Patients are not clinic members. Every other role belongs to an org.
    -- org_admin with a null org cannot be represented, so a bad row cannot
    -- fall through into the no-approval path.
    CONSTRAINT accounts_org_matches_role CHECK (
        (role = 'patient' AND org_id IS NULL)
        OR (role <> 'patient' AND org_id IS NOT NULL)
    )
);

CREATE TABLE sessions (
    id                  uuid PRIMARY KEY,
    token_hash          bytea NOT NULL UNIQUE,
    account_id          uuid NOT NULL REFERENCES accounts (id),
    credential_version  int NOT NULL
);

CREATE TABLE agents (
    id                 uuid PRIMARY KEY,
    name               text NOT NULL,
    api_key_hash       bytea NOT NULL UNIQUE,
    role               text NOT NULL CHECK (role IN ('agent', 'senior')),
    linked_account_id  uuid NULL REFERENCES accounts (id)
);

CREATE TABLE recoveries (
    id                      uuid PRIMARY KEY,
    account_id              uuid NOT NULL REFERENCES accounts (id),
    initiated_by            uuid NOT NULL REFERENCES agents (id),
    required_approver       text NOT NULL CHECK (required_approver IN ('none', 'org_admin', 'senior_agent')),
    approved_by_agent       uuid NULL REFERENCES agents (id),
    approved_by_account     uuid NULL REFERENCES accounts (id),
    ticket_id               text NOT NULL CHECK (char_length(ticket_id) BETWEEN 1 AND 64),
    reason                  text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
    -- Per-item length is enforced in the service. Cardinality is enforced here
    -- so a bug cannot write an unbounded attestation into the audit trail.
    verification_performed  text[] NOT NULL CHECK (cardinality(verification_performed) <= 10),
    email_token_hash        bytea NULL,
    sms_code_mac            bytea NULL,
    cancel_token_hash       bytea NOT NULL,
    status                  text NOT NULL CHECK (status IN (
        'pending_approval', 'pending', 'completed', 'cancelled', 'expired', 'locked'
    )),
    attempts                int NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    expires_at              timestamptz NOT NULL,
    created_at              timestamptz NOT NULL,
    approved_at             timestamptz NULL,
    completed_at            timestamptz NULL,
    -- Terminal-transition time. Cooldown uses this, not created_at, so a
    -- recovery that sat for 24h and was then cancelled still counts.
    -- Lazy expiry sets it to expires_at (when it actually died), not to the
    -- later moment we noticed, or the next initiate would always look recent.
    closed_at               timestamptz NULL
);

-- One active recovery per account, enforced by the database.
-- Application code inserts and maps a unique violation to 409. It does not
-- check-then-insert.
CREATE UNIQUE INDEX one_active_recovery
    ON recoveries (account_id)
    WHERE status IN ('pending_approval', 'pending');

-- A presented token must resolve to one row.
CREATE UNIQUE INDEX recoveries_email_token_hash_key
    ON recoveries (email_token_hash)
    WHERE email_token_hash IS NOT NULL;

CREATE UNIQUE INDEX recoveries_cancel_token_hash_key
    ON recoveries (cancel_token_hash);

-- Agent hourly limit counts rows for one agent.
CREATE INDEX recoveries_agent_created_idx
    ON recoveries (initiated_by, created_at);

-- Account cooldown scans recent terminal rows.
CREATE INDEX recoveries_account_closed_idx
    ON recoveries (account_id, closed_at);

CREATE TABLE audit_log (
    id           bigserial PRIMARY KEY,
    ts           timestamptz NOT NULL,
    actor_type   text NOT NULL,
    actor_id     text NOT NULL,
    action       text NOT NULL,
    account_id   uuid NULL,
    recovery_id  uuid NULL,
    detail       jsonb NOT NULL,
    prev_hash    bytea NOT NULL,
    hash         bytea NOT NULL
);

CREATE TABLE outbox (
    id           bigserial PRIMARY KEY,
    ts           timestamptz NOT NULL,
    channel      text NOT NULL CHECK (channel IN ('email', 'sms')),
    destination  text NOT NULL,
    template     text NOT NULL,
    payload      jsonb NOT NULL
);
