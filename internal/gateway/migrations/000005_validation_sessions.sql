-- SPDX-License-Identifier: AGPL-3.0-or-later
ALTER TABLE oidc_gateway_sessions ADD COLUMN is_validation BOOLEAN NOT NULL DEFAULT FALSE;
