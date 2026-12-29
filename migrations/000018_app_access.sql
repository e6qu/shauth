-- SPDX-License-Identifier: AGPL-3.0-or-later
ALTER TABLE users DROP CONSTRAINT users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (
    role IN ('developer','admin') OR
    (role='applicant' AND github_id IS NOT NULL AND email_verified AND password_hash IS NULL)
);

CREATE TABLE app_access_requests (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id UUID NOT NULL REFERENCES managed_apps(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','revoked')),
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at TIMESTAMPTZ,
    decided_by UUID REFERENCES users(id),
    CHECK (user_id IS DISTINCT FROM decided_by),
    CHECK ((status = 'pending') = (decided_at IS NULL AND decided_by IS NULL))
);
CREATE UNIQUE INDEX app_access_current ON app_access_requests(user_id,app_id,client_id)
    WHERE status IN ('pending','approved');
CREATE INDEX app_access_rate ON app_access_requests(user_id,requested_at);
CREATE INDEX app_access_queue ON app_access_requests(status,requested_at);
