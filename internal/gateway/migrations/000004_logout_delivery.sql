-- SPDX-License-Identifier: AGPL-3.0-or-later
ALTER TABLE oidc_gateway_logout_tokens
  ADD COLUMN delivery_pending boolean NOT NULL DEFAULT false;
