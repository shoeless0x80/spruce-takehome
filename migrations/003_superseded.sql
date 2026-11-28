-- Superseded is terminal. The row leaves the one-active index, and its
-- token, code, and cancel token stop working. It does not start a cooldown.
ALTER TABLE recoveries DROP CONSTRAINT recoveries_status_check;
ALTER TABLE recoveries ADD CONSTRAINT recoveries_status_check CHECK (status IN (
    'pending_approval', 'pending', 'completed', 'cancelled', 'expired', 'locked', 'superseded'
));
