-- A lost channel is recovered on the one channel still on file.
-- not_before is when that single factor becomes usable. NULL means both
-- channels are in play and completion does not wait.
ALTER TABLE recoveries
    ADD COLUMN lost_channel text NULL CHECK (lost_channel IN ('phone', 'email')),
    ADD COLUMN not_before timestamptz NULL;
