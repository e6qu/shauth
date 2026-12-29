// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// RoleApplicant is limited to verified GitHub identities. It grants no OIDC
// client access by itself and cannot be selected in invitations or mappings.
const RoleApplicant Role = "applicant"

var ErrAccessRate = errors.New("request limit reached")
var ErrAccessState = errors.New("access request is unavailable or already decided")

type AppAccess struct {
	AdminOnly   bool       `json:"admin_only"`
	ID          string     `json:"id"`
	UserID      string     `json:"user_id"`
	Username    string     `json:"username"`
	GitHubLogin string     `json:"github_login"`
	Email       string     `json:"email"`
	AppID       string     `json:"app_id"`
	App         string     `json:"app"`
	Status      string     `json:"status"`
	RequestedAt time.Time  `json:"requested_at"`
	DecidedAt   *time.Time `json:"decided_at"`
}

func (s *Store) Applicant(ctx context.Context, githubID int64) (bool, error) {
	var scoped bool
	err := s.db(ctx).QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE github_id=$1 AND role='applicant')", githubID).Scan(&scoped)
	return scoped, err
}

// ValidationDeadline admits only a dedicated validation identity while its
// checked-out run holds a live lease. No usernames or client-supplied flags.
func (s *Store) ValidationDeadline(ctx context.Context, user User) (time.Time, error) {
	if user.Role != RoleDeveloper || user.DisabledAt != nil {
		return time.Time{}, nil
	}
	var deadline time.Time
	err := s.db(ctx).QueryRow(ctx, `SELECT r.lease_expires_at FROM users u
 JOIN app_validation_runs r ON r.id=u.validation_run_id
 WHERE u.id=$1::uuid AND u.is_validation AND u.disabled_at IS NULL AND u.role='developer'
 AND r.status='running' AND r.lease_expires_at>now()`, user.ID).Scan(&deadline)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	return deadline, err
}

func (s *Store) MayUseClient(ctx context.Context, user User, client string) (bool, error) {
	if s.AdminOnly(client) && user.Role != RoleAdmin {
		deadline, err := s.ValidationDeadline(ctx, user)
		return !deadline.IsZero() && err == nil, err
	}
	switch user.Role {
	case RoleAdmin, RoleDeveloper:
		return user.DisabledAt == nil, nil
	case RoleApplicant:
		if client == "" || user.DisabledAt != nil {
			return false, nil
		}
		var granted bool
		err := s.db(ctx).QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM app_access_requests r
      JOIN managed_apps a ON a.id=r.app_id AND a.oidc_client_id=r.client_id
      JOIN users u ON u.id=r.user_id
      WHERE r.user_id=$1::uuid AND r.client_id=$2 AND r.status='approved'
      AND u.disabled_at IS NULL AND u.role='applicant' AND u.email_verified AND u.github_id IS NOT NULL)`, user.ID, client).Scan(&granted)
		return granted, err
	default:
		return false, nil
	}
}

func (s *Store) RequestAccess(ctx context.Context, userID, appID string) (string, error) {
	if !identifierPattern.MatchString(appID) {
		return "", ErrAccessState
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	// Serialize all submissions by this account, even for different applications.
	var locked string
	err = tx.QueryRow(ctx, "SELECT id::text FROM users WHERE id=$1::uuid AND disabled_at IS NULL AND NOT is_validation FOR UPDATE", userID).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrAccessState
	}
	if err != nil {
		return "", err
	}
	var limited bool
	if err = tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE requested_at > now()-interval '1 hour')>=5 OR
 count(*) FILTER(WHERE status='pending')>=10 OR
 count(*) FILTER(WHERE app_id=$2::uuid AND (status IN ('pending','approved') OR requested_at > now()-interval '24 hours'))>0
 FROM app_access_requests WHERE user_id=$1::uuid`, userID, appID).Scan(&limited); err != nil {
		return "", err
	}
	if limited {
		return "", ErrAccessRate
	}
	id := randomUUID()
	tag, err := tx.Exec(ctx, `INSERT INTO app_access_requests(id,user_id,app_id,client_id,status)
 SELECT $1::uuid,$2::uuid,id,oidc_client_id,'pending' FROM managed_apps WHERE id=$3::uuid AND oidc_client_id<>ALL($4::text[])`, id, userID, appID, s.adminOnly)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		return "", ErrAccessState
	}
	return id, tx.Commit(ctx)
}

func (s *Store) DecideAccess(ctx context.Context, adminID, id, decision string) (string, error) {
	if !identifierPattern.MatchString(id) {
		return "", ErrAccessState
	}
	var userID string
	err := s.db(ctx).QueryRow(ctx, `UPDATE app_access_requests r SET status=$3,decided_at=now(),decided_by=$2::uuid
 FROM users admin,managed_apps a,users target
 WHERE r.id=$1::uuid AND r.user_id<>admin.id AND admin.id=$2::uuid AND admin.role='admin' AND admin.disabled_at IS NULL
 AND target.id=r.user_id AND (target.disabled_at IS NULL OR $3<>'approved')
 AND a.id=r.app_id AND a.oidc_client_id=r.client_id AND ($3<>'approved' OR a.oidc_client_id<>ALL($4::text[]))
 AND ((r.status='pending' AND $3 IN ('approved','denied')) OR (r.status='approved' AND $3='revoked'))
 RETURNING r.user_id::text`, id, adminID, decision, s.adminOnly).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrAccessState
	}
	return userID, err
}

func (s *Store) AccessRequests(ctx context.Context, userID string, admin bool) ([]AppAccess, error) {
	rows, err := s.db(ctx).Query(ctx, `SELECT r.id::text AS id,u.id::text AS user_id,u.username,COALESCE(u.github_login,'') AS github_login,u.email,
 a.id::text AS app_id,a.name AS app,r.status,r.requested_at,r.decided_at,a.oidc_client_id=ANY($3::text[]) AS admin_only
 FROM app_access_requests r JOIN users u ON u.id=r.user_id JOIN managed_apps a ON a.id=r.app_id AND a.oidc_client_id=r.client_id
 WHERE r.user_id=$1::uuid OR ($2 AND EXISTS(SELECT 1 FROM users WHERE id=$1::uuid AND role='admin' AND disabled_at IS NULL))
 ORDER BY CASE r.status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,r.requested_at DESC`, userID, admin, s.adminOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return pgx.CollectRows(rows, pgx.RowToStructByName[AppAccess])
}
