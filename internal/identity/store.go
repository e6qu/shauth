// SPDX-License-Identifier: AGPL-3.0-or-later

// Package identity persists Shauth users and browser sessions in PostgreSQL.
package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

type Role string

const (
	RoleDeveloper Role = "developer"
	RoleAdmin     Role = "admin"
)

// identifierPattern rejects a malformed identifier before it reaches a UUID
// cast, where PostgreSQL would answer with an internal fault rather than the
// "not found" the caller deserves.
var identifierPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

var immutableReleaseRevisionPattern = regexp.MustCompile(`^([0-9a-f]{12,64}|sha256:[0-9a-f]{64})$`)
var browserBootstrapTokenPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var oidcContractHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

const validationBrowserBootstrapLifetime = 10 * time.Minute
const LogoutCorrelationLifetime = 2 * time.Minute
const LogoutCompletionLifetime = 5 * time.Minute
const LogoutCorrelationRetention = 24 * time.Hour
const logoutCorrelationCleanupLease = 30 * time.Second

type User struct {
	ID                string
	Username          string
	Email             string
	EmailVerified     bool
	GitHubLogin       string
	FederatedIdentity string
	IdentitySource    string
	Role              Role
	DisabledAt        *time.Time
	CreatedAt         time.Time
}

// Identity sources reported by ListUsers for machine-readable consumers.
const (
	IdentitySourceLocal  = "local"
	IdentitySourceGitHub = "github"
	IdentitySourceEntra  = "entra"
)

type Session struct {
	ID        string
	UserID    string
	CreatedAt time.Time
	LastSeen  time.Time
	ExpiresAt time.Time
	RevokedAt *time.Time
	UserAgent string
	RemoteIP  net.IP
	Active    bool
}

type LogoutCorrelationGrant struct {
	ID                      string
	SubjectID               string
	BrowserSessionID        string
	ActiveBrowserSessionIDs []string
	BrowserHydraSessionIDs  []string
	ActiveHydraSessionIDs   []string
	ManagedClientID         string
	SignedOutURL            string
	CleanupAttempts         int
}
type Invitation struct {
	ID         string
	Email      string
	Role       Role
	State      string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	AcceptedAt *time.Time
	RevokedAt  *time.Time
	InvitedBy  string
}

// Invitation states reported by ListInvitations. Only a pending invitation
// can still create an account.
const (
	InvitationPending  = "pending"
	InvitationAccepted = "accepted"
	InvitationRevoked  = "revoked"
	InvitationExpired  = "expired"
)

func invitationState(invitation Invitation, now time.Time) string {
	switch {
	case invitation.AcceptedAt != nil:
		return InvitationAccepted
	case invitation.RevokedAt != nil:
		return InvitationRevoked
	case !invitation.ExpiresAt.After(now):
		return InvitationExpired
	default:
		return InvitationPending
	}
}

type GitHubRoleMapping struct {
	ID     string
	Kind   string
	Target string
	// GitHubUserID is the numeric account a user rule grants a role to. Zero
	// means a rule recorded before IDs were kept, which the next sign-in
	// with a matching login binds.
	GitHubUserID int64
	Role         Role
	CreatedAt    time.Time
}
type ManagedApp struct {
	ID               string
	Slug             string
	Name             string
	Description      string
	LaunchURL        string
	OIDCClientID     string
	OIDCContractHash string
	HealthURL        string
	MonitoringURL    string
	ValidationURL    string
	SignedOutURL     string
	ReleaseRevision  string
	CreatedAt        time.Time
}

type AppValidationRun struct {
	ID                     string
	ManagedAppID           string
	AppSlug                string
	AppName                string
	OIDCClientID           string
	LaunchURL              string
	ValidationURL          string
	SignedOutURL           string
	LogoutBridgeURL        string
	Direction              string
	ReleaseRevision        string
	ValidationContractHash string
	Status                 string
	RequestedAt            time.Time
	StartedAt              *time.Time
	CompletedAt            *time.Time
	DurationMilliseconds   *int64
	Failure                string
	ValidationUsername     string
	ValidationEmail        string
	Witness                *AppValidationWitness
}

type AppValidationWitness struct {
	ManagedAppID    string `json:"managed_app_id"`
	AppSlug         string `json:"app_slug"`
	AppName         string `json:"app_name"`
	OIDCClientID    string `json:"oidc_client_id"`
	LaunchURL       string `json:"launch_url"`
	ValidationURL   string `json:"validation_url"`
	SignedOutURL    string `json:"signed_out_url"`
	LogoutBridgeURL string `json:"logout_bridge_url"`
	ReleaseRevision string `json:"release_revision"`
}

const (
	ValidationFromShauth = "from_shauth"
	ValidationFromApp    = "from_app"
	ValidationQueued     = "queued"
	ValidationRunning    = "running"
	ValidationPassed     = "passed"
	ValidationFailed     = "failed"
)

type Store struct {
	pool      *pgxpool.Pool
	adminOnly []string
}

// WithAdminOnlyClients returns a policy-bound store sharing the connection pool.
func (s *Store) WithAdminOnlyClients(ids []string) *Store {
	return &Store{pool: s.pool, adminOnly: append([]string{}, ids...)}
}

func (s *Store) AdminOnly(client string) bool { return slices.Contains(s.adminOnly, client) }

const bootstrapManagedAppsLockID int64 = 0x5348415554484150

// bootstrapLockWait bounds how long a starting replica waits for another to
// finish reconciling the deployment's apps.
const bootstrapLockWait = 2 * time.Minute

func NewStore(pool *pgxpool.Pool) (*Store, error) {
	if pool == nil {
		return nil, fmt.Errorf("identity store requires a PostgreSQL pool")
	}
	return &Store{pool: pool, adminOnly: []string{}}, nil
}

func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// database is what the store's queries run against: the pool, or the
// transaction of an advisory lock the caller holds.
type database interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, arguments ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, arguments ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
}

type lockTransactionKey struct{}

// db returns the transaction of the advisory lock held by this call chain,
// if any, so the work done under the lock uses the lock's own connection.
// Taking a second pooled connection while holding the first deadlocks the
// pool once as many callers wait on the lock as the pool has connections.
// A transaction a store method begins inside it becomes a savepoint.
func (s *Store) db(ctx context.Context) database {
	if tx, ok := ctx.Value(lockTransactionKey{}).(pgx.Tx); ok {
		return tx
	}
	return s.pool
}

// advisoryLockWait bounds how long a caller queues behind another holder of
// the same lock before giving up with an error.
const advisoryLockWait = "30s"

// withTransactionLock runs run while holding a transaction-scoped advisory
// lock. Everything run does through the store joins that transaction, which
// commits only if run succeeds, and PostgreSQL releases the lock even if this
// process dies.
func (s *Store) withTransactionLock(ctx context.Context, what, lockSQL string, run func(context.Context) error, arguments ...any) error {
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin %s lock: %w", what, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '`+advisoryLockWait+`'`); err != nil {
		return fmt.Errorf("bound %s lock wait: %w", what, err)
	}
	if _, err := tx.Exec(ctx, lockSQL, arguments...); err != nil {
		return fmt.Errorf("lock %s: %w", what, err)
	}
	if err := run(context.WithValue(ctx, lockTransactionKey{}, tx)); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit %s lock: %w", what, err)
	}
	return nil
}

// LockBootstrapManagedApps serializes the cross-system PostgreSQL/Ory Hydra
// reconciliation performed by every Shauth replica during startup.
// The wait is bounded: a replica stuck holding the lock must make the others
// fail their start visibly rather than hang without serving or logging.
func (s *Store) LockBootstrapManagedApps(ctx context.Context) (func(), error) {
	connection, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire bootstrap reconciliation connection: %w", err)
	}
	lockContext, cancel := context.WithTimeout(ctx, bootstrapLockWait)
	defer cancel()
	if _, err := connection.Exec(lockContext, `SELECT pg_advisory_lock($1)`, bootstrapManagedAppsLockID); err != nil {
		connection.Release()
		if lockContext.Err() != nil && ctx.Err() == nil {
			return nil, fmt.Errorf("lock bootstrap reconciliation: another replica held it for over %s", bootstrapLockWait)
		}
		return nil, fmt.Errorf("lock bootstrap reconciliation: %w", err)
	}
	return func() {
		_, _ = connection.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, bootstrapManagedAppsLockID)
		connection.Release()
	}, nil
}

func (s *Store) SessionPolicy(ctx context.Context) (SessionPolicy, error) {
	var absoluteSeconds, idleSeconds, oidcSeconds, accessSeconds, idSeconds, refreshSeconds int64
	var updatedAt time.Time
	err := s.db(ctx).QueryRow(ctx, `SELECT browser_absolute_lifetime_seconds,browser_idle_timeout_seconds,oidc_session_lifetime_seconds,access_token_lifetime_seconds,id_token_lifetime_seconds,refresh_token_lifetime_seconds,updated_at FROM session_policy WHERE singleton=TRUE`).
		Scan(&absoluteSeconds, &idleSeconds, &oidcSeconds, &accessSeconds, &idSeconds, &refreshSeconds, &updatedAt)
	if err != nil {
		return SessionPolicy{}, fmt.Errorf("read session policy: %w", err)
	}
	policy := SessionPolicy{
		BrowserAbsoluteLifetime: time.Duration(absoluteSeconds) * time.Second,
		BrowserIdleTimeout:      time.Duration(idleSeconds) * time.Second,
		OIDCSessionLifetime:     time.Duration(oidcSeconds) * time.Second,
		AccessTokenLifetime:     time.Duration(accessSeconds) * time.Second,
		IDTokenLifetime:         time.Duration(idSeconds) * time.Second,
		RefreshTokenLifetime:    time.Duration(refreshSeconds) * time.Second,
		UpdatedAt:               updatedAt.UTC(),
	}
	if err := policy.Validate(); err != nil {
		return SessionPolicy{}, fmt.Errorf("stored session policy: %w", err)
	}
	return policy, nil
}

// UpdateSessionPolicy stores the policy and reports when it was stored. The
// time comes from PostgreSQL, like every other timestamp in this schema: a
// value written from the service's clock and compared against one written by
// the database's cannot be ordered, and this column exists to be ordered.
func (s *Store) UpdateSessionPolicy(ctx context.Context, policy SessionPolicy) (time.Time, error) {
	if err := policy.Validate(); err != nil {
		return time.Time{}, err
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("begin session policy update: %w", err)
	}
	defer tx.Rollback(ctx)
	var updatedAt time.Time
	err = tx.QueryRow(ctx, `UPDATE session_policy SET browser_absolute_lifetime_seconds=$1,browser_idle_timeout_seconds=$2,oidc_session_lifetime_seconds=$3,access_token_lifetime_seconds=$4,id_token_lifetime_seconds=$5,refresh_token_lifetime_seconds=$6,updated_at=now() WHERE singleton=TRUE RETURNING updated_at`,
		int64(policy.BrowserAbsoluteLifetime/time.Second), int64(policy.BrowserIdleTimeout/time.Second), int64(policy.OIDCSessionLifetime/time.Second), int64(policy.AccessTokenLifetime/time.Second), int64(policy.IDTokenLifetime/time.Second), int64(policy.RefreshTokenLifetime/time.Second)).
		Scan(&updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, fmt.Errorf("session policy record is missing")
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("update session policy: %w", err)
	}
	// A shorter absolute lifetime applies to sessions that already exist:
	// an operator who shortens it during an incident must not leave month-old
	// sessions valid under the old limit. A longer one never extends them.
	if _, err := tx.Exec(ctx, `UPDATE sessions SET expires_at=created_at+make_interval(secs => $1)
		WHERE revoked_at IS NULL AND expires_at>created_at+make_interval(secs => $1)`, int64(policy.BrowserAbsoluteLifetime/time.Second)); err != nil {
		return time.Time{}, fmt.Errorf("apply the absolute lifetime to existing sessions: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return time.Time{}, fmt.Errorf("commit session policy update: %w", err)
	}
	return updatedAt.UTC(), nil
}

// EnsureInitialGitHubRoleMappings records the configured defaults exactly once.
// Administrators may subsequently remove or replace them from the private UI.
func (s *Store) EnsureInitialGitHubRoleMappings(ctx context.Context, developerTeam, adminTeam string) error {
	if err := ValidateGitHubRoleMapping("team", developerTeam, RoleDeveloper); err != nil {
		return err
	}
	if err := ValidateGitHubRoleMapping("team", adminTeam, RoleAdmin); err != nil {
		return err
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin initial GitHub mappings: %w", err)
	}
	defer tx.Rollback(ctx)
	var createdAt time.Time
	err = tx.QueryRow(ctx, `INSERT INTO service_metadata (key,created_at) VALUES ('initial_github_role_mappings',now()) ON CONFLICT (key) DO NOTHING RETURNING created_at`).Scan(&createdAt)
	if err == pgx.ErrNoRows {
		return tx.Commit(ctx)
	}
	if err != nil {
		return fmt.Errorf("record initial GitHub mappings: %w", err)
	}
	for _, mapping := range []struct {
		target string
		role   Role
	}{{developerTeam, RoleDeveloper}, {adminTeam, RoleAdmin}} {
		_, err = tx.Exec(ctx, `INSERT INTO github_role_mappings (id,kind,target,role,created_at) VALUES ($1::uuid,'team',$2,$3,now())`, randomUUID(), normalizeGitHubTarget("team", mapping.target), mapping.role)
		if err != nil {
			return fmt.Errorf("create initial GitHub mapping: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit initial GitHub mappings: %w", err)
	}
	return nil
}

// CreateGitHubRoleMapping records an access rule. A user rule must carry the
// account's numeric GitHub ID; organization and team rules carry none.
func (s *Store) CreateGitHubRoleMapping(ctx context.Context, kind, target string, githubUserID int64, role Role) (GitHubRoleMapping, error) {
	if err := ValidateGitHubRoleMapping(kind, target, role); err != nil {
		return GitHubRoleMapping{}, err
	}
	if (kind == "user") != (githubUserID > 0) {
		return GitHubRoleMapping{}, invalidInput("only a GitHub user rule names a GitHub account ID, and it must")
	}
	var mapping GitHubRoleMapping
	var userID *int64
	if githubUserID > 0 {
		userID = &githubUserID
	}
	err := s.db(ctx).QueryRow(ctx, `INSERT INTO github_role_mappings (id,kind,target,github_user_id,role,created_at) VALUES ($1::uuid,$2,$3,$4,$5,now()) RETURNING id::text,kind,target,COALESCE(github_user_id,0),role,created_at`, randomUUID(), kind, normalizeGitHubTarget(kind, target), userID, role).
		Scan(&mapping.ID, &mapping.Kind, &mapping.Target, &mapping.GitHubUserID, &mapping.Role, &mapping.CreatedAt)
	if err != nil {
		return GitHubRoleMapping{}, classifyWriteError("create GitHub role mapping", err)
	}
	return mapping, nil
}

func (s *Store) ListGitHubRoleMappings(ctx context.Context) ([]GitHubRoleMapping, error) {
	rows, err := s.db(ctx).Query(ctx, `SELECT id::text,kind,target,COALESCE(github_user_id,0),role,created_at FROM github_role_mappings ORDER BY kind,target`)
	if err != nil {
		return nil, fmt.Errorf("list GitHub role mappings: %w", err)
	}
	defer rows.Close()
	var mappings []GitHubRoleMapping
	for rows.Next() {
		var mapping GitHubRoleMapping
		if err := rows.Scan(&mapping.ID, &mapping.Kind, &mapping.Target, &mapping.GitHubUserID, &mapping.Role, &mapping.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan GitHub role mapping: %w", err)
		}
		mappings = append(mappings, mapping)
	}
	return mappings, rows.Err()
}

// BindGitHubUserMapping records the numeric account ID of a user rule that
// predates IDs. It reports whether this call bound the rule: a rule already
// bound, or an account another rule is already bound to, is left alone.
func (s *Store) BindGitHubUserMapping(ctx context.Context, id string, githubUserID int64) (bool, error) {
	if githubUserID <= 0 {
		return false, invalidInput("GitHub account ID must be positive")
	}
	command, err := s.db(ctx).Exec(ctx, `UPDATE github_role_mappings SET github_user_id=$2 WHERE id=$1::uuid AND kind='user' AND github_user_id IS NULL AND NOT EXISTS (SELECT 1 FROM github_role_mappings WHERE github_user_id=$2)`, id, githubUserID)
	if err != nil {
		return false, classifyWriteError("bind GitHub user rule", err)
	}
	return command.RowsAffected() == 1, nil
}

// ErrGitHubRoleMappingNotFound reports that no GitHub role mapping matches
// the requested identifier.
var ErrGitHubRoleMappingNotFound = errors.New("GitHub role mapping not found")

// DeleteGitHubRoleMapping removes an access rule and returns it, so the caller
// can end the sessions of the accounts that may have held a role through it.
func (s *Store) DeleteGitHubRoleMapping(ctx context.Context, id string) (GitHubRoleMapping, error) {
	var mapping GitHubRoleMapping
	err := s.db(ctx).QueryRow(ctx, `DELETE FROM github_role_mappings WHERE id=$1::uuid RETURNING id::text,kind,target,COALESCE(github_user_id,0),role,created_at`, id).
		Scan(&mapping.ID, &mapping.Kind, &mapping.Target, &mapping.GitHubUserID, &mapping.Role, &mapping.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return GitHubRoleMapping{}, ErrGitHubRoleMappingNotFound
	}
	if err != nil {
		return GitHubRoleMapping{}, fmt.Errorf("delete GitHub role mapping: %w", err)
	}
	return mapping, nil
}

// GitHubAccountsPossiblyGrantedBy lists the active GitHub-federated accounts
// that may hold a role through an access rule. A user rule names one account.
// Organization and team membership is only known to GitHub at sign-in, so
// for those every GitHub account currently holding the rule's role is
// listed; ending their sessions makes each one sign in again and be
// re-evaluated against the rules that remain.
func (s *Store) GitHubAccountsPossiblyGrantedBy(ctx context.Context, mapping GitHubRoleMapping) ([]string, error) {
	var rows pgx.Rows
	var err error
	switch {
	case mapping.Kind == "user" && mapping.GitHubUserID > 0:
		rows, err = s.db(ctx).Query(ctx, `SELECT id::text FROM users WHERE github_id=$1 AND disabled_at IS NULL`, mapping.GitHubUserID)
	case mapping.Kind == "user":
		rows, err = s.db(ctx).Query(ctx, `SELECT id::text FROM users WHERE lower(github_login)=lower($1) AND disabled_at IS NULL`, mapping.Target)
	default:
		rows, err = s.db(ctx).Query(ctx, `SELECT id::text FROM users WHERE github_id IS NOT NULL AND role=$1 AND disabled_at IS NULL`, mapping.Role)
	}
	if err != nil {
		return nil, fmt.Errorf("list accounts granted by a GitHub rule: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// GitHubUserID returns the account federated with a GitHub numeric ID.
func (s *Store) GitHubUserID(ctx context.Context, githubID int64) (string, error) {
	var userID string
	err := s.db(ctx).QueryRow(ctx, `SELECT id::text FROM users WHERE github_id=$1`, githubID).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrUserNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read user by GitHub ID: %w", err)
	}
	return userID, nil
}

func (s *Store) CreateManagedApp(ctx context.Context, app ManagedApp) (ManagedApp, error) {
	app = normalizeManagedApp(app)
	if err := ValidateManagedApp(app); err != nil {
		return ManagedApp{}, err
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return ManagedApp{}, fmt.Errorf("begin create managed app: %w", err)
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `INSERT INTO managed_apps (id,slug,name,description,launch_url,oidc_client_id,oidc_contract_hash,health_url,monitoring_url,validation_url,signed_out_url,release_revision,created_at) VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,''),$10,$11,$12,now()) RETURNING id::text,slug,name,description,launch_url,oidc_client_id,oidc_contract_hash,health_url,COALESCE(monitoring_url,''),validation_url,signed_out_url,release_revision,created_at`, randomUUID(), app.Slug, app.Name, app.Description, app.LaunchURL, app.OIDCClientID, app.OIDCContractHash, app.HealthURL, app.MonitoringURL, app.ValidationURL, app.SignedOutURL, app.ReleaseRevision).Scan(&app.ID, &app.Slug, &app.Name, &app.Description, &app.LaunchURL, &app.OIDCClientID, &app.OIDCContractHash, &app.HealthURL, &app.MonitoringURL, &app.ValidationURL, &app.SignedOutURL, &app.ReleaseRevision, &app.CreatedAt)
	if err != nil {
		return ManagedApp{}, classifyWriteError("create managed app", err)
	}
	if err := enqueueAllAppValidations(ctx, tx, nil, time.Now().UTC()); err != nil {
		return ManagedApp{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ManagedApp{}, fmt.Errorf("commit create managed app: %w", err)
	}
	return app, nil
}

// ReconcileBootstrapManagedApp makes bootstrap configuration authoritative
// while refusing to take over an administrator-owned slug with another client.
func (s *Store) ReconcileBootstrapManagedApp(ctx context.Context, app ManagedApp) (ManagedApp, error) {
	app = normalizeManagedApp(app)
	if err := ValidateManagedApp(app); err != nil {
		return ManagedApp{}, err
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return ManagedApp{}, fmt.Errorf("begin reconcile bootstrap managed app: %w", err)
	}
	defer tx.Rollback(ctx)
	var previous ManagedApp
	previousErr := tx.QueryRow(ctx, `SELECT name,description,launch_url,oidc_client_id,oidc_contract_hash,health_url,COALESCE(monitoring_url,''),validation_url,signed_out_url,release_revision FROM managed_apps WHERE slug=$1 FOR UPDATE`, app.Slug).
		Scan(&previous.Name, &previous.Description, &previous.LaunchURL, &previous.OIDCClientID, &previous.OIDCContractHash, &previous.HealthURL, &previous.MonitoringURL, &previous.ValidationURL, &previous.SignedOutURL, &previous.ReleaseRevision)
	if previousErr != nil && !errors.Is(previousErr, pgx.ErrNoRows) {
		return ManagedApp{}, fmt.Errorf("read bootstrap managed app revision: %w", previousErr)
	}
	err = tx.QueryRow(ctx, `
		INSERT INTO managed_apps (id,slug,name,description,launch_url,oidc_client_id,oidc_contract_hash,health_url,monitoring_url,validation_url,signed_out_url,release_revision,created_at)
		VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,''),$10,$11,$12,now())
		ON CONFLICT (slug) DO UPDATE SET
			name=EXCLUDED.name,
			description=EXCLUDED.description,
			launch_url=EXCLUDED.launch_url,
			oidc_contract_hash=EXCLUDED.oidc_contract_hash,
			health_url=EXCLUDED.health_url,
			monitoring_url=EXCLUDED.monitoring_url,
			validation_url=EXCLUDED.validation_url,
			signed_out_url=EXCLUDED.signed_out_url,
			release_revision=EXCLUDED.release_revision
		WHERE managed_apps.oidc_client_id=EXCLUDED.oidc_client_id
		RETURNING id::text,slug,name,description,launch_url,oidc_client_id,oidc_contract_hash,health_url,COALESCE(monitoring_url,''),validation_url,signed_out_url,release_revision,created_at`,
		randomUUID(), app.Slug, app.Name, app.Description, app.LaunchURL, app.OIDCClientID, app.OIDCContractHash, app.HealthURL, app.MonitoringURL, app.ValidationURL, app.SignedOutURL, app.ReleaseRevision).
		Scan(&app.ID, &app.Slug, &app.Name, &app.Description, &app.LaunchURL, &app.OIDCClientID, &app.OIDCContractHash, &app.HealthURL, &app.MonitoringURL, &app.ValidationURL, &app.SignedOutURL, &app.ReleaseRevision, &app.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedApp{}, fmt.Errorf("managed app slug %q belongs to another OpenID Connect client", app.Slug)
	}
	if err != nil {
		return ManagedApp{}, fmt.Errorf("reconcile bootstrap managed app: %w", err)
	}
	if errors.Is(previousErr, pgx.ErrNoRows) || !sameManagedAppValidationContract(previous, app) {
		if err := enqueueAllAppValidations(ctx, tx, nil, time.Now().UTC()); err != nil {
			return ManagedApp{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return ManagedApp{}, fmt.Errorf("commit reconcile bootstrap managed app: %w", err)
	}
	return app, nil
}

// ReconcileManagedAppOIDCContract records the live authorization-provider
// registration and invalidates both validation directions when it changes.
func (s *Store) ReconcileManagedAppOIDCContract(ctx context.Context, appID, contractHash string) error {
	if !oidcContractHashPattern.MatchString(contractHash) {
		return fmt.Errorf("managed app OIDC registration contract hash is invalid")
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin managed app OIDC registration reconciliation: %w", err)
	}
	defer tx.Rollback(ctx)
	apps, err := loadManagedAppsForValidation(ctx, tx)
	if err != nil {
		return err
	}
	previous := ""
	for _, app := range apps {
		if app.ID == appID {
			previous = app.OIDCContractHash
			break
		}
	}
	if previous == "" {
		return fmt.Errorf("managed app not found")
	}
	if previous == contractHash {
		return tx.Commit(ctx)
	}
	if _, err := tx.Exec(ctx, `UPDATE managed_apps SET oidc_contract_hash=$2 WHERE id=$1::uuid`, appID, contractHash); err != nil {
		return fmt.Errorf("update managed app OIDC registration contract: %w", err)
	}
	if err := enqueueAllAppValidations(ctx, tx, nil, time.Now().UTC()); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit managed app OIDC registration reconciliation: %w", err)
	}
	return nil
}

func sameManagedAppValidationContract(left, right ManagedApp) bool {
	return left.Name == right.Name &&
		left.Description == right.Description &&
		left.LaunchURL == right.LaunchURL &&
		left.OIDCClientID == right.OIDCClientID &&
		left.OIDCContractHash == right.OIDCContractHash &&
		left.HealthURL == right.HealthURL &&
		left.MonitoringURL == right.MonitoringURL &&
		left.ValidationURL == right.ValidationURL &&
		left.SignedOutURL == right.SignedOutURL &&
		left.ReleaseRevision == right.ReleaseRevision
}

func managedAppValidationContractHash(app ManagedApp, witness *ManagedApp) string {
	fields := []string{
		app.Slug,
		app.Name,
		app.Description,
		app.LaunchURL,
		app.OIDCClientID,
		app.OIDCContractHash,
		app.HealthURL,
		app.MonitoringURL,
		app.ValidationURL,
		app.SignedOutURL,
		app.ReleaseRevision,
	}
	if witness != nil {
		fields = append(fields,
			witness.ID,
			witness.Slug,
			witness.Name,
			witness.OIDCClientID,
			witness.OIDCContractHash,
			witness.LaunchURL,
			witness.ValidationURL,
			witness.SignedOutURL,
			witness.ReleaseRevision,
		)
	}
	contract := strings.Join(fields, "\x00")
	digest := sha256.Sum256([]byte(contract))
	return hex.EncodeToString(digest[:])
}

// ValidateBootstrapManagedAppOwnership reports whether the catalog already
// contains the exact slug/client pair that bootstrap is allowed to reconcile.
// Either coordinate belonging to a different record is an ownership conflict.
func (s *Store) ValidateBootstrapManagedAppOwnership(ctx context.Context, app ManagedApp) (bool, error) {
	app = normalizeManagedApp(app)
	rows, err := s.db(ctx).Query(ctx, `SELECT slug,oidc_client_id FROM managed_apps WHERE slug=$1 OR oidc_client_id=$2`, app.Slug, app.OIDCClientID)
	if err != nil {
		return false, fmt.Errorf("query bootstrap managed app ownership: %w", err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var slug, clientID string
		if err := rows.Scan(&slug, &clientID); err != nil {
			return false, fmt.Errorf("scan bootstrap managed app ownership: %w", err)
		}
		if slug != app.Slug || clientID != app.OIDCClientID {
			return false, fmt.Errorf("managed app slug %q or OpenID Connect client %q belongs to another registration", app.Slug, app.OIDCClientID)
		}
		found = true
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("read bootstrap managed app ownership: %w", err)
	}
	return found, nil
}

func normalizeManagedApp(app ManagedApp) ManagedApp {
	app.Slug = strings.TrimSpace(app.Slug)
	app.Name = strings.TrimSpace(app.Name)
	app.Description = strings.TrimSpace(app.Description)
	app.LaunchURL = strings.TrimSpace(app.LaunchURL)
	app.OIDCClientID = strings.TrimSpace(app.OIDCClientID)
	app.OIDCContractHash = strings.TrimSpace(app.OIDCContractHash)
	app.HealthURL = strings.TrimSpace(app.HealthURL)
	app.MonitoringURL = strings.TrimSpace(app.MonitoringURL)
	app.ValidationURL = strings.TrimSpace(app.ValidationURL)
	app.SignedOutURL = strings.TrimSpace(app.SignedOutURL)
	app.ReleaseRevision = strings.TrimSpace(app.ReleaseRevision)
	return app
}

func (s *Store) ListManagedApps(ctx context.Context) ([]ManagedApp, error) {
	rows, err := s.db(ctx).Query(ctx, `SELECT id::text,slug,name,description,launch_url,oidc_client_id,oidc_contract_hash,health_url,COALESCE(monitoring_url,''),validation_url,signed_out_url,release_revision,created_at FROM managed_apps ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list managed apps: %w", err)
	}
	defer rows.Close()
	var apps []ManagedApp
	for rows.Next() {
		var app ManagedApp
		if err := rows.Scan(&app.ID, &app.Slug, &app.Name, &app.Description, &app.LaunchURL, &app.OIDCClientID, &app.OIDCContractHash, &app.HealthURL, &app.MonitoringURL, &app.ValidationURL, &app.SignedOutURL, &app.ReleaseRevision, &app.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan managed app: %w", err)
		}
		apps = append(apps, app)
	}
	return apps, rows.Err()
}

// IsManagedOIDCClient reports whether an OAuth client belongs to an app that
// Shauth administrators have explicitly enrolled in the catalog.
func (s *Store) IsManagedOIDCClient(ctx context.Context, clientID string) (bool, error) {
	var managed bool
	if err := s.db(ctx).QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_apps WHERE oidc_client_id=$1)`, strings.TrimSpace(clientID)).Scan(&managed); err != nil {
		return false, fmt.Errorf("check managed OAuth client: %w", err)
	}
	return managed, nil
}

// ManagedAppByClientID returns the catalog app registered for an OpenID
// Connect client, or ErrManagedAppNotFound.
func (s *Store) ManagedAppByClientID(ctx context.Context, clientID string) (ManagedApp, error) {
	var app ManagedApp
	err := s.db(ctx).QueryRow(ctx, `SELECT id::text,slug,name,launch_url,oidc_client_id,signed_out_url FROM managed_apps WHERE oidc_client_id=$1`, strings.TrimSpace(clientID)).Scan(&app.ID, &app.Slug, &app.Name, &app.LaunchURL, &app.OIDCClientID, &app.SignedOutURL)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedApp{}, ErrManagedAppNotFound
	}
	if err != nil {
		return ManagedApp{}, fmt.Errorf("get managed app by OpenID Connect client: %w", err)
	}
	return app, nil
}

func (s *Store) ManagedApp(ctx context.Context, id string) (ManagedApp, error) {
	var app ManagedApp
	err := s.db(ctx).QueryRow(ctx, `SELECT id::text,slug,name,description,launch_url,oidc_client_id,oidc_contract_hash,health_url,COALESCE(monitoring_url,''),validation_url,signed_out_url,release_revision,created_at FROM managed_apps WHERE id=$1::uuid`, id).Scan(&app.ID, &app.Slug, &app.Name, &app.Description, &app.LaunchURL, &app.OIDCClientID, &app.OIDCContractHash, &app.HealthURL, &app.MonitoringURL, &app.ValidationURL, &app.SignedOutURL, &app.ReleaseRevision, &app.CreatedAt)
	if err != nil {
		return ManagedApp{}, fmt.Errorf("get managed app: %w", err)
	}
	return app, nil
}

// ErrManagedAppDeploymentOwned reports an attempt to remove an app that the
// deployment's bootstrap configuration declares. Removing only its catalog
// row would leave its OAuth client behind, and every replica would then
// refuse to start; it is removed from that configuration instead.
var ErrManagedAppDeploymentOwned = errors.New("this app is declared by the deployment's bootstrap configuration; remove it there")

// DeleteManagedApp removes one catalog entry addressed by identifier or slug,
// unless its slug is one the deployment declares, and queues fresh
// validations for the remaining apps, because removing a relying party
// changes the witness ring every other check depends on. It returns the
// removed app's slug.
func (s *Store) DeleteManagedApp(ctx context.Context, ref ManagedAppRef, deploymentOwnedSlugs []string) (string, error) {
	if ref.All() {
		return "", invalidInput("a managed app identifier or slug is required")
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("begin delete managed app: %w", err)
	}
	defer tx.Rollback(ctx)
	var slug string
	if ref.ID != "" {
		err = tx.QueryRow(ctx, `SELECT slug FROM managed_apps WHERE id=$1::uuid FOR UPDATE`, ref.ID).Scan(&slug)
	} else {
		err = tx.QueryRow(ctx, `SELECT slug FROM managed_apps WHERE slug=$1 FOR UPDATE`, ref.Slug).Scan(&slug)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrManagedAppNotFound
	}
	if err != nil {
		return "", fmt.Errorf("find managed app: %w", err)
	}
	if slices.Contains(deploymentOwnedSlugs, slug) {
		return "", ErrManagedAppDeploymentOwned
	}
	if _, err := tx.Exec(ctx, `DELETE FROM managed_apps WHERE slug=$1`, slug); err != nil {
		return "", fmt.Errorf("delete managed app: %w", err)
	}
	if err := enqueueAllAppValidations(ctx, tx, nil, time.Now().UTC()); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("commit delete managed app: %w", err)
	}
	return slug, nil
}

// oidcClientLockSeed keeps the advisory-lock namespace for OAuth client
// identifiers distinct from every other advisory lock this service takes.
const oidcClientLockSeed int64 = 0x53484f4944434c49

// WithOIDCClientLock runs an operation while holding an exclusive lock on one
// OAuth client identifier. Deleting a client and registering an app against it
// each read the provider and then write, so without this they can interleave
// and leave a catalog entry pointing at a client that no longer exists —
// single sign-on for that application is broken from that moment on. The lock
// is transaction-scoped, so PostgreSQL releases it even if this process dies
// mid-operation.
func (s *Store) WithOIDCClientLock(ctx context.Context, clientID string, run func(context.Context) error) error {
	return s.withTransactionLock(ctx, "OAuth client", `SELECT pg_advisory_xact_lock(hashtextextended($1,$2))`, run, strings.TrimSpace(clientID), oidcClientLockSeed)
}

// sessionPolicyLockID names the advisory lock that serializes changes to the
// session policy with OAuth client registrations, which copy its lifetimes.
const sessionPolicyLockID int64 = 0x5348415554485350

// WithSessionPolicyLock runs an operation that reads the session policy and
// writes it into Ory Hydra, or changes it, holding a transaction-scoped
// lock that PostgreSQL releases even if this process dies.
func (s *Store) WithSessionPolicyLock(ctx context.Context, run func(context.Context) error) error {
	return s.withTransactionLock(ctx, "session policy", `SELECT pg_advisory_xact_lock($1)`, run, sessionPolicyLockID)
}

func (s *Store) ManagedAppUsesOIDCClient(ctx context.Context, clientID string) (bool, error) {
	var exists bool
	if err := s.db(ctx).QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_apps WHERE oidc_client_id=$1)`, strings.TrimSpace(clientID)).Scan(&exists); err != nil {
		return false, fmt.Errorf("query managed app OAuth client: %w", err)
	}
	return exists, nil
}

func loadManagedAppsForValidation(ctx context.Context, tx pgx.Tx) ([]ManagedApp, error) {
	rows, err := tx.Query(ctx, `SELECT id::text,slug,name,description,launch_url,oidc_client_id,oidc_contract_hash,health_url,COALESCE(monitoring_url,''),validation_url,signed_out_url,release_revision FROM managed_apps ORDER BY slug FOR UPDATE`)
	if err != nil {
		return nil, fmt.Errorf("lock managed app validation contracts: %w", err)
	}
	defer rows.Close()
	var apps []ManagedApp
	for rows.Next() {
		var app ManagedApp
		if err := rows.Scan(&app.ID, &app.Slug, &app.Name, &app.Description, &app.LaunchURL, &app.OIDCClientID, &app.OIDCContractHash, &app.HealthURL, &app.MonitoringURL, &app.ValidationURL, &app.SignedOutURL, &app.ReleaseRevision); err != nil {
			return nil, fmt.Errorf("scan managed app validation contract: %w", err)
		}
		apps = append(apps, app)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list managed app validation contracts: %w", err)
	}
	return apps, nil
}

func validationWitness(target ManagedApp, apps []ManagedApp) *ManagedApp {
	targetURL, _ := url.Parse(target.LaunchURL)
	targetIndex := -1
	for index := range apps {
		if apps[index].ID == target.ID {
			targetIndex = index
			break
		}
	}
	for offset := 1; offset < len(apps); offset++ {
		index := (targetIndex + offset) % len(apps)
		candidate := &apps[index]
		candidateURL, _ := url.Parse(candidate.LaunchURL)
		if candidate.ID != target.ID && candidate.OIDCClientID != target.OIDCClientID && !sameURLOrigin(targetURL, candidateURL) {
			return candidate
		}
	}
	return nil
}

func enqueueAppValidation(ctx context.Context, tx pgx.Tx, app ManagedApp, witness *ManagedApp, requestedBy *string, now time.Time) error {
	contractHash := managedAppValidationContractHash(app, witness)
	var witnessID, witnessSlug, witnessName, witnessClientID, witnessLaunchURL, witnessValidationURL, witnessSignedOutURL, witnessRevision any
	if witness != nil {
		witnessID, witnessSlug, witnessName = witness.ID, witness.Slug, witness.Name
		witnessClientID, witnessLaunchURL = witness.OIDCClientID, witness.LaunchURL
		witnessValidationURL, witnessSignedOutURL, witnessRevision = witness.ValidationURL, witness.SignedOutURL, witness.ReleaseRevision
	}
	for _, direction := range []string{ValidationFromShauth, ValidationFromApp} {
		var requester any
		if requestedBy != nil {
			requester = *requestedBy
		}
		_, err := tx.Exec(ctx, `
			DELETE FROM app_validation_runs WHERE managed_app_id=$1::uuid AND direction=$2 AND status='queued' AND validation_contract_hash<>$3`,
			app.ID, direction, contractHash)
		if err != nil {
			return fmt.Errorf("remove superseded %s application validation: %w", direction, err)
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO app_validation_runs(
				id,managed_app_id,app_slug,app_name,oidc_client_id,launch_url,validation_url,signed_out_url,
				direction,release_revision,validation_contract_hash,
				witness_managed_app_id,witness_app_slug,witness_app_name,witness_oidc_client_id,witness_launch_url,witness_validation_url,witness_signed_out_url,witness_release_revision,
				status,requested_by,requested_at)
			VALUES ($1::uuid,$2::uuid,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::uuid,$13,$14,$15,$16,$17,$18,$19,'queued',$20::uuid,$21)
			ON CONFLICT (managed_app_id,direction,validation_contract_hash)
			WHERE status IN ('queued','running') DO NOTHING`,
			randomUUID(), app.ID, app.Slug, app.Name, app.OIDCClientID, app.LaunchURL, app.ValidationURL, app.SignedOutURL,
			direction, app.ReleaseRevision, contractHash,
			witnessID, witnessSlug, witnessName, witnessClientID, witnessLaunchURL, witnessValidationURL, witnessSignedOutURL, witnessRevision,
			requester, now)
		if err != nil {
			return fmt.Errorf("enqueue %s application validation: %w", direction, err)
		}
	}
	return nil
}

func enqueueAllAppValidations(ctx context.Context, tx pgx.Tx, requestedBy *string, now time.Time) error {
	apps, err := loadManagedAppsForValidation(ctx, tx)
	if err != nil {
		return err
	}
	for _, app := range apps {
		if err := enqueueAppValidation(ctx, tx, app, validationWitness(app, apps), requestedBy, now); err != nil {
			return err
		}
	}
	return nil
}

// ErrManagedAppNotFound reports that no registered managed app matches the
// requested identifier or slug.
var ErrManagedAppNotFound = errors.New("managed app not found")

// EnqueueAppValidations schedules both catalog-entry and direct-entry browser
// checks. Duplicate pending checks for the exact same application contract
// collapse into one queue entry per direction.
// ManagedAppRef addresses one managed app by exactly one of its identifiers,
// or every app when both are empty. Operators address apps by slug and the
// browser interface addresses them by internal identifier; both reach the
// same records.
type ManagedAppRef struct {
	ID   string
	Slug string
}

func (ref ManagedAppRef) matches(app ManagedApp) bool {
	if ref.ID != "" {
		return app.ID == ref.ID
	}
	return app.Slug == ref.Slug
}

// All reports whether the reference selects every registered app.
func (ref ManagedAppRef) All() bool { return ref.ID == "" && ref.Slug == "" }

// EnqueueAppValidations schedules both the catalog-entry and direct-entry
// browser checks for the referenced app, or for every app when the reference
// selects all of them, and returns the slugs it queued in catalog order.
// Duplicate pending checks for the exact same application contract collapse
// into one queue entry per direction. requestedBy records the operator who
// asked for the run and is empty for token-authorized callers.
func (s *Store) EnqueueAppValidations(ctx context.Context, ref ManagedAppRef, requestedBy string, now time.Time) ([]string, error) {
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin enqueue application validations: %w", err)
	}
	defer tx.Rollback(ctx)
	apps, err := loadManagedAppsForValidation(ctx, tx)
	if err != nil {
		return nil, err
	}
	var requester *string
	if requestedBy != "" {
		requester = &requestedBy
	}
	slugs := make([]string, 0, len(apps))
	for _, app := range apps {
		if !ref.All() && !ref.matches(app) {
			continue
		}
		if err := enqueueAppValidation(ctx, tx, app, validationWitness(app, apps), requester, now.UTC()); err != nil {
			return nil, err
		}
		slugs = append(slugs, app.Slug)
	}
	if len(slugs) == 0 && !ref.All() {
		return nil, ErrManagedAppNotFound
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit enqueue application validations: %w", err)
	}
	return slugs, nil
}

// LatestAppValidationRuns returns the most recent durable result for each app
// and direction, including queued and running work.
func (s *Store) LatestAppValidationRuns(ctx context.Context) (map[string]map[string]AppValidationRun, error) {
	rows, err := s.db(ctx).Query(ctx, `
		SELECT DISTINCT ON (r.managed_app_id,r.direction)
			r.id::text,r.managed_app_id::text,r.app_slug,r.app_name,r.oidc_client_id,r.launch_url,r.validation_url,r.signed_out_url,r.direction,r.release_revision,r.validation_contract_hash,r.status,
			r.requested_at,r.started_at,r.completed_at,r.duration_milliseconds,r.failure,
			r.witness_managed_app_id::text,r.witness_app_slug,r.witness_app_name,r.witness_oidc_client_id,r.witness_launch_url,r.witness_validation_url,r.witness_signed_out_url,r.witness_release_revision
		FROM app_validation_runs r
		ORDER BY r.managed_app_id,r.direction,r.requested_at DESC,r.id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list application validation results: %w", err)
	}
	defer rows.Close()
	results := map[string]map[string]AppValidationRun{}
	for rows.Next() {
		run, err := scanAppValidationRun(rows)
		if err != nil {
			return nil, err
		}
		if results[run.ManagedAppID] == nil {
			results[run.ManagedAppID] = map[string]AppValidationRun{}
		}
		results[run.ManagedAppID][run.Direction] = run
	}
	return results, rows.Err()
}

// LatestAppValidationRunsForApp returns the most recent durable result for one
// app in each direction without scanning other app histories.
func (s *Store) LatestAppValidationRunsForApp(ctx context.Context, appID string) (map[string]AppValidationRun, error) {
	rows, err := s.db(ctx).Query(ctx, `
		SELECT DISTINCT ON (r.direction)
			r.id::text,r.managed_app_id::text,r.app_slug,r.app_name,r.oidc_client_id,r.launch_url,r.validation_url,r.signed_out_url,r.direction,r.release_revision,r.validation_contract_hash,r.status,
			r.requested_at,r.started_at,r.completed_at,r.duration_milliseconds,r.failure,
			r.witness_managed_app_id::text,r.witness_app_slug,r.witness_app_name,r.witness_oidc_client_id,r.witness_launch_url,r.witness_validation_url,r.witness_signed_out_url,r.witness_release_revision
		FROM app_validation_runs r
		WHERE r.managed_app_id=$1::uuid
		ORDER BY r.direction,r.requested_at DESC,r.id DESC`, appID)
	if err != nil {
		return nil, fmt.Errorf("list application validation results: %w", err)
	}
	defer rows.Close()
	results := map[string]AppValidationRun{}
	for rows.Next() {
		run, err := scanAppValidationRun(rows)
		if err != nil {
			return nil, err
		}
		results[run.Direction] = run
	}
	return results, rows.Err()
}

// AppValidationRunHistory returns durable validation runs ordered newest
// first, optionally filtered to one app slug.
func (s *Store) AppValidationRunHistory(ctx context.Context, slug string, limit int) ([]AppValidationRun, error) {
	rows, err := s.db(ctx).Query(ctx, `
		SELECT
			r.id::text,r.managed_app_id::text,r.app_slug,r.app_name,r.oidc_client_id,r.launch_url,r.validation_url,r.signed_out_url,r.direction,r.release_revision,r.validation_contract_hash,r.status,
			r.requested_at,r.started_at,r.completed_at,r.duration_milliseconds,r.failure,
			r.witness_managed_app_id::text,r.witness_app_slug,r.witness_app_name,r.witness_oidc_client_id,r.witness_launch_url,r.witness_validation_url,r.witness_signed_out_url,r.witness_release_revision
		FROM app_validation_runs r
		WHERE $1::text='' OR r.app_slug=$1::text
		ORDER BY r.requested_at DESC,r.id DESC
		LIMIT $2`, slug, limit)
	if err != nil {
		return nil, fmt.Errorf("list application validation history: %w", err)
	}
	defer rows.Close()
	var runs []AppValidationRun
	for rows.Next() {
		run, err := scanAppValidationRun(rows)
		if err != nil {
			return nil, err
		}
		runs = append(runs, run)
	}
	return runs, rows.Err()
}

func scanAppValidationRun(rows pgx.Rows) (AppValidationRun, error) {
	var run AppValidationRun
	var witnessID, witnessSlug, witnessName, witnessClientID, witnessLaunchURL, witnessValidationURL, witnessSignedOutURL, witnessRevision *string
	if err := rows.Scan(&run.ID, &run.ManagedAppID, &run.AppSlug, &run.AppName, &run.OIDCClientID, &run.LaunchURL, &run.ValidationURL, &run.SignedOutURL, &run.Direction, &run.ReleaseRevision, &run.ValidationContractHash, &run.Status, &run.RequestedAt, &run.StartedAt, &run.CompletedAt, &run.DurationMilliseconds, &run.Failure,
		&witnessID, &witnessSlug, &witnessName, &witnessClientID, &witnessLaunchURL, &witnessValidationURL, &witnessSignedOutURL, &witnessRevision); err != nil {
		return AppValidationRun{}, fmt.Errorf("scan application validation result: %w", err)
	}
	if witnessID != nil {
		run.Witness = &AppValidationWitness{ManagedAppID: *witnessID, AppSlug: *witnessSlug, AppName: *witnessName, OIDCClientID: *witnessClientID, LaunchURL: *witnessLaunchURL, ValidationURL: *witnessValidationURL, SignedOutURL: *witnessSignedOutURL, ReleaseRevision: *witnessRevision}
	}
	return run, nil
}

// appValidationClaimLockID serializes the count-and-claim decision in
// ClaimAppValidation across every worker, the same way the row lock on the
// single control row this replaced did -- without it, two workers could both
// read a running count under appValidationConcurrencyLimit and both claim,
// running one more validation than the budget allows.
const appValidationClaimLockID int64 = 0x5348415554484156

// appValidationConcurrencyLimit bounds how many browser checks run at once.
// A full redeploy re-queues both directions for every registered app; run
// one at a time and that queue drains at the pace of its slowest check
// instead of its number of checks. Each worker is one Chromium instance
// (2 vCPU / 2 GiB in its deployment), so this is sized to the host's real
// headroom, not chosen arbitrarily.
const appValidationConcurrencyLimit = 3

// appValidationLeaseDuration must cover the slowest legitimate check, not
// the typical one. ECS Dev Desktop's core-functionality check provisions a
// real workspace and waits out its full stop-and-snapshot lifecycle (up to
// 20 minutes) before tearing it down -- a 10-minute lease failed that check
// on its own account, not on an actual defect, indistinguishable in the
// record from a worker that really had hung.
const appValidationLeaseDuration = 30 * time.Minute

// ClaimAppValidation leases one queued check, up to appValidationConcurrencyLimit
// running at once. A worker that never completed its lease (crashed, or the
// deploy that recreates every container mid-check) is reaped inline here
// rather than left to block that slot indefinitely.
func (s *Store) ClaimAppValidation(ctx context.Context, now time.Time) (*AppValidationRun, error) {
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin claim application validation: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, appValidationClaimLockID); err != nil {
		return nil, fmt.Errorf("lock application validation queue: %w", err)
	}
	nowUTC := now.UTC()
	expiredRows, err := tx.Query(ctx, `UPDATE app_validation_runs SET status='failed',completed_at=$1,lease_expires_at=NULL,duration_milliseconds=GREATEST(0,EXTRACT(EPOCH FROM ($1-started_at))*1000)::bigint,failure='validator lease expired' WHERE status='running' AND lease_expires_at<$1 RETURNING id::text`, nowUTC)
	if err != nil {
		return nil, fmt.Errorf("expire abandoned application validations: %w", err)
	}
	var expiredIDs []string
	for expiredRows.Next() {
		var expiredID string
		if err := expiredRows.Scan(&expiredID); err != nil {
			expiredRows.Close()
			return nil, fmt.Errorf("scan expired application validation: %w", err)
		}
		expiredIDs = append(expiredIDs, expiredID)
	}
	expiredRows.Close()
	if err := expiredRows.Err(); err != nil {
		return nil, fmt.Errorf("expire abandoned application validations: %w", err)
	}
	if len(expiredIDs) > 0 {
		// A run that never completed never released the validation identity it
		// checked out in ClaimAppValidation below; an abandoned lease must free
		// it back to the pool the same way a normal completion does, or that
		// identity stays checked out forever and the pool shrinks by one every
		// time a worker crashes mid-check.
		if _, err := tx.Exec(ctx, `UPDATE users SET validation_run_id=NULL WHERE validation_run_id=ANY($1::uuid[])`, expiredIDs); err != nil {
			return nil, fmt.Errorf("release validation identities for expired application validations: %w", err)
		}
	}
	var runningCount int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM app_validation_runs WHERE status='running'`).Scan(&runningCount); err != nil {
		return nil, fmt.Errorf("count running application validations: %w", err)
	}
	if runningCount >= appValidationConcurrencyLimit {
		return nil, tx.Commit(ctx)
	}
	var run AppValidationRun
	var witnessID, witnessSlug, witnessName, witnessClientID, witnessLaunchURL, witnessValidationURL, witnessSignedOutURL, witnessRevision *string
	// A running validation's witness app must stay untouched by anything else
	// for the run's duration: the witness step signs it in and depends on that
	// session surviving until the target's own checks finish observing it. A
	// second, concurrently running validation that targets that same app (its
	// own direct sign-out check, say) or uses it as its own witness invalidates
	// that assumption from underneath the first run. Excluding every app that
	// is a target or a witness of a currently running row -- from being
	// claimed as either a target or a witness -- keeps every app in exactly
	// one active role at a time, the invariant true validation runs relied on
	// before concurrency existed to break it.
	err = tx.QueryRow(ctx, `
		WITH busy_apps AS (
			SELECT managed_app_id AS id FROM app_validation_runs WHERE status='running'
			UNION
			SELECT witness_managed_app_id FROM app_validation_runs WHERE status='running' AND witness_managed_app_id IS NOT NULL
		)
		SELECT r.id::text,r.managed_app_id::text,r.app_slug,r.app_name,r.oidc_client_id,r.launch_url,r.validation_url,r.signed_out_url,r.direction,r.release_revision,r.status,r.requested_at,
			r.witness_managed_app_id::text,r.witness_app_slug,r.witness_app_name,r.witness_oidc_client_id,r.witness_launch_url,r.witness_validation_url,r.witness_signed_out_url,r.witness_release_revision
		FROM app_validation_runs r
		WHERE r.status='queued'
		  AND r.managed_app_id NOT IN (SELECT id FROM busy_apps)
		  AND (r.witness_managed_app_id IS NULL OR r.witness_managed_app_id NOT IN (SELECT id FROM busy_apps))
		ORDER BY r.requested_at,r.id LIMIT 1 FOR UPDATE OF r SKIP LOCKED`).
		Scan(&run.ID, &run.ManagedAppID, &run.AppSlug, &run.AppName, &run.OIDCClientID, &run.LaunchURL, &run.ValidationURL, &run.SignedOutURL, &run.Direction, &run.ReleaseRevision, &run.Status, &run.RequestedAt,
			&witnessID, &witnessSlug, &witnessName, &witnessClientID, &witnessLaunchURL, &witnessValidationURL, &witnessSignedOutURL, &witnessRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, tx.Commit(ctx)
	}
	if err != nil {
		return nil, fmt.Errorf("select application validation: %w", err)
	}
	if witnessID != nil {
		run.Witness = &AppValidationWitness{ManagedAppID: *witnessID, AppSlug: *witnessSlug, AppName: *witnessName, OIDCClientID: *witnessClientID, LaunchURL: *witnessLaunchURL, ValidationURL: *witnessValidationURL, SignedOutURL: *witnessSignedOutURL, ReleaseRevision: *witnessRevision}
	}
	// Every concurrently running check needs its own validation identity: Ory
	// Hydra's back-channel logout token carries both sid and sub, and a
	// relying party that correlates by sub as well as sid would otherwise
	// treat one run's routine sign-out check as revoking every other running
	// run's session for the same subject. The pool is sized to
	// appValidationConcurrencyLimit, so a free identity is always available
	// here precisely because runningCount was just proven under that limit.
	var validationUserID string
	if err := tx.QueryRow(ctx, `SELECT id::text,username,email FROM users WHERE is_validation=TRUE AND validation_run_id IS NULL FOR UPDATE SKIP LOCKED LIMIT 1`).Scan(&validationUserID, &run.ValidationUsername, &run.ValidationEmail); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("no validation identity available despite capacity for a new run")
		}
		return nil, fmt.Errorf("claim validation identity: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET validation_run_id=$2::uuid WHERE id=$1::uuid`, validationUserID, run.ID); err != nil {
		return nil, fmt.Errorf("check out validation identity: %w", err)
	}
	started := nowUTC
	lease := started.Add(appValidationLeaseDuration)
	if _, err := tx.Exec(ctx, `UPDATE app_validation_runs SET status='running',started_at=$2,lease_expires_at=$3 WHERE id=$1::uuid`, run.ID, started, lease); err != nil {
		return nil, fmt.Errorf("lease application validation: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit claim application validation: %w", err)
	}
	run.Status, run.StartedAt = ValidationRunning, &started
	return &run, nil
}

func (s *Store) CompleteAppValidation(ctx context.Context, runID, status, failure string, now time.Time) error {
	if status != ValidationPassed && status != ValidationFailed {
		return fmt.Errorf("application validation result must be passed or failed")
	}
	failure = truncateUTF8(failure, 1000)
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin complete application validation: %w", err)
	}
	defer tx.Rollback(ctx)
	command, err := tx.Exec(ctx, `UPDATE app_validation_runs SET status=$2,completed_at=$3,lease_expires_at=NULL,duration_milliseconds=GREATEST(0,EXTRACT(EPOCH FROM ($3-started_at))*1000)::bigint,failure=$4 WHERE id=$1::uuid AND status='running'`, runID, status, now.UTC(), strings.TrimSpace(failure))
	if err != nil {
		return fmt.Errorf("complete application validation: %w", err)
	}
	if command.RowsAffected() != 1 {
		return fmt.Errorf("active application validation not found")
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET validation_run_id=NULL WHERE validation_run_id=$1::uuid`, runID); err != nil {
		return fmt.Errorf("release validation identity: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit application validation result: %w", err)
	}
	return nil
}

// ExpireAbandonedAppValidation records a durable failure when a worker did not
// complete its leased browser check. A later worker can then claim the queue.
func (s *Store) ExpireAbandonedAppValidation(ctx context.Context, now time.Time) error {
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin expire application validation: %w", err)
	}
	defer tx.Rollback(ctx)
	expiredRows, err := tx.Query(ctx, `UPDATE app_validation_runs SET status='failed',completed_at=$1,lease_expires_at=NULL,duration_milliseconds=GREATEST(0,EXTRACT(EPOCH FROM ($1-started_at))*1000)::bigint,failure='validator lease expired' WHERE status='running' AND lease_expires_at<$1 RETURNING id::text`, now.UTC())
	if err != nil {
		return fmt.Errorf("expire abandoned application validations: %w", err)
	}
	var expiredIDs []string
	for expiredRows.Next() {
		var expiredID string
		if err := expiredRows.Scan(&expiredID); err != nil {
			expiredRows.Close()
			return fmt.Errorf("scan expired application validation: %w", err)
		}
		expiredIDs = append(expiredIDs, expiredID)
	}
	expiredRows.Close()
	if err := expiredRows.Err(); err != nil {
		return fmt.Errorf("expire abandoned application validations: %w", err)
	}
	if len(expiredIDs) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE users SET validation_run_id=NULL WHERE validation_run_id=ANY($1::uuid[])`, expiredIDs); err != nil {
			return fmt.Errorf("release validation identities for expired application validations: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit expired application validation: %w", err)
	}
	return nil
}

// ValidateGitHubRoleMapping checks an access rule before anything acts on it.
func ValidateGitHubRoleMapping(kind, target string, role Role) error {
	if kind != "user" && kind != "organization" && kind != "team" {
		return invalidInput("GitHub mapping kind must be user, organization, or team")
	}
	if strings.TrimSpace(target) == "" || (kind == "team" && len(strings.Split(strings.TrimSpace(target), "/")) != 2) {
		return invalidInput("GitHub mapping target is invalid")
	}
	if role != RoleDeveloper && role != RoleAdmin {
		return invalidInput("GitHub mapping role is invalid")
	}
	return nil
}

// ValidateManagedApp checks app-owned endpoint coordinates.
func ValidateManagedApp(app ManagedApp) error {
	if len(app.Slug) < 3 || len(app.Slug) > 63 {
		return invalidField("slug", "app slug must be between 3 and 63 characters")
	}
	for index, character := range app.Slug {
		if !(character >= 'a' && character <= 'z') && !(character >= '0' && character <= '9') && character != '-' || (character == '-' && (index == 0 || index == len(app.Slug)-1)) {
			return invalidField("slug", "app slug must use lowercase letters, digits, and interior hyphens")
		}
	}
	for _, required := range []struct{ field, value, label string }{
		{"name", app.Name, "display name"}, {"oidc_client_id", app.OIDCClientID, "OIDC client ID"}, {"description", app.Description, "description"},
	} {
		if strings.TrimSpace(required.value) == "" {
			return invalidField(required.field, "app %s is required", required.label)
		}
	}
	if !oidcContractHashPattern.MatchString(app.OIDCContractHash) {
		return invalidInput("app OIDC registration contract hash must be a lowercase SHA-256 digest")
	}
	if !immutableReleaseRevisionPattern.MatchString(app.ReleaseRevision) {
		return invalidField("release_revision", "app release revision must be a 12–64 character lowercase hexadecimal commit or a sha256 digest")
	}
	launchURL, err := url.ParseRequestURI(strings.TrimSpace(app.LaunchURL))
	if err != nil || !validManagedAppURL(launchURL) {
		return invalidField("launch_url", "app launch URL must use HTTPS unless it targets loopback")
	}
	healthURL, err := url.ParseRequestURI(strings.TrimSpace(app.HealthURL))
	if err != nil || !validManagedAppURL(healthURL) {
		return invalidField("health_url", "app health URL must use HTTPS unless it targets loopback")
	}
	if !sameURLOrigin(launchURL, healthURL) {
		return invalidField("health_url", "app launch and health URLs must use one application origin")
	}
	for _, coordinate := range []struct{ field, label, raw string }{
		{"validation_url", "validation", app.ValidationURL}, {"signed_out_url", "signed-out", app.SignedOutURL},
	} {
		parsed, err := url.ParseRequestURI(coordinate.raw)
		if err != nil || !validManagedAppURL(parsed) {
			return invalidField(coordinate.field, "app %s URL must use HTTPS unless it targets loopback", coordinate.label)
		}
		if !sameURLOrigin(launchURL, parsed) {
			return invalidField(coordinate.field, "app launch and %s URLs must use one application origin", coordinate.label)
		}
	}
	if app.MonitoringURL != "" {
		monitoringURL, err := url.ParseRequestURI(app.MonitoringURL)
		if err != nil || !validManagedAppURL(monitoringURL) {
			return invalidField("monitoring_url", "app monitoring URL must use HTTPS unless it targets loopback")
		}
		if !sameURLOrigin(launchURL, monitoringURL) {
			return invalidField("monitoring_url", "app launch and monitoring URLs must use one application origin")
		}
	}
	return nil
}

func sameURLOrigin(left, right *url.URL) bool {
	return left != nil && right != nil && strings.EqualFold(left.Scheme, right.Scheme) && strings.EqualFold(left.Host, right.Host)
}

func validManagedAppURL(value *url.URL) bool {
	if value == nil || value.Host == "" || value.User != nil || value.Fragment != "" {
		return false
	}
	if value.Scheme == "https" {
		return true
	}
	host := strings.Trim(strings.ToLower(value.Hostname()), "[]")
	return value.Scheme == "http" && (host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "::1" || net.ParseIP(host).IsLoopback())
}

func normalizeGitHubTarget(kind, target string) string {
	target = strings.TrimSpace(target)
	if kind == "user" || kind == "organization" || kind == "team" {
		return strings.ToLower(target)
	}
	return target
}

func (s *Store) CreatePasswordUser(ctx context.Context, username, email, password string, role Role) (User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return User{}, invalidInput("username, email, and a password of at least 14 characters are required")
	}
	username, hash, err := passwordCredential(username, password)
	if err != nil {
		return User{}, err
	}
	if role != RoleDeveloper && role != RoleAdmin {
		return User{}, invalidInput("invalid role")
	}
	return insertUser(ctx, s.db(ctx), randomUUID(), username, email, true, hash, nil, "", role)
}

// passwordCredential validates and hashes a local credential before any
// transaction opens, so the deliberately slow hash never holds a row lock.
// maxPasswordBytes is bcrypt's input limit. A longer password is refused
// as the person's input error rather than failing as an internal fault.
const maxPasswordBytes = 72

func passwordCredential(username, password string) (string, []byte, error) {
	username = strings.TrimSpace(username)
	if username == "" || len(password) < 14 {
		return "", nil, invalidInput("username, email, and a password of at least 14 characters are required")
	}
	if len(password) > maxPasswordBytes {
		return "", nil, invalidInput("a password can be at most %d bytes long", maxPasswordBytes)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", nil, fmt.Errorf("hash password: %w", err)
	}
	return username, hash, nil
}

// EnsureBootstrapAdmin creates the explicitly configured break-glass admin on
// first start and promotes the same email on later starts. A disabled
// bootstrap account stays disabled: an operator who contained a compromised
// break-glass credential must not see a restart silently undo that.
func (s *Store) EnsureBootstrapAdmin(ctx context.Context, email, password string) (User, error) {
	if email == "" {
		return User{}, nil
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || len(password) < 14 || len(password) > maxPasswordBytes {
		return User{}, fmt.Errorf("bootstrap admin email and a password of 14 to %d bytes are required", maxPasswordBytes)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, fmt.Errorf("hash bootstrap admin password: %w", err)
	}
	username := strings.Split(email, "@")[0]
	var user User
	err = s.db(ctx).QueryRow(ctx, `INSERT INTO users (id,username,email,email_verified,password_hash,role,created_at)
	VALUES ($1::uuid,$2,$3,TRUE,$4,'admin',now())
	ON CONFLICT (email) DO UPDATE SET password_hash=EXCLUDED.password_hash,email_verified=TRUE,role='admin'
	WHERE users.is_validation=FALSE
	RETURNING id::text,username,email,email_verified,COALESCE(github_login,''),role,disabled_at,created_at`, randomUUID(), username, email, hash).
		Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.GitHubLogin, &user.Role, &user.DisabledAt, &user.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, fmt.Errorf("bootstrap administrator email belongs to the validation account")
	}
	if err != nil {
		return User{}, fmt.Errorf("ensure bootstrap admin: %w", err)
	}
	return user, nil
}

// EnsureValidationUsers provisions the dedicated real browser-validation
// identity pool: appValidationConcurrencyLimit accounts (username-1/email+1,
// username-2/email+2, ...), each developer-role with no administrative
// privileges. ClaimAppValidation checks one out per running validation, so
// every concurrently running check authenticates as its own subject --
// see the pool's schema comment (migration 000014) for why that matters.
func (s *Store) EnsureValidationUsers(ctx context.Context, username, email string) ([]User, error) {
	if username == "" && email == "" {
		return nil, nil
	}
	username = strings.TrimSpace(username)
	email = strings.ToLower(strings.TrimSpace(email))
	if username == "" || email == "" {
		return nil, fmt.Errorf("validation username and email are required")
	}
	atSign := strings.LastIndex(email, "@")
	if atSign < 1 {
		return nil, fmt.Errorf("validation email is invalid")
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin validation user provisioning: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('shauth-validation-identity'))`); err != nil {
		return nil, fmt.Errorf("lock validation user provisioning: %w", err)
	}
	users := make([]User, 0, appValidationConcurrencyLimit)
	for slot := 1; slot <= appValidationConcurrencyLimit; slot++ {
		slotUsername := fmt.Sprintf("%s-%d", username, slot)
		slotEmail := fmt.Sprintf("%s+%d%s", email[:atSign], slot, email[atSign:])
		var existingID string
		err = tx.QueryRow(ctx, `SELECT id::text FROM users WHERE username=$1 AND is_validation=TRUE FOR UPDATE`, slotUsername).Scan(&existingID)
		var user User
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			err = tx.QueryRow(ctx, `INSERT INTO users (id,username,email,email_verified,password_hash,role,is_validation,created_at)
				VALUES ($1::uuid,$2,$3,TRUE,NULL,'developer',TRUE,now())
				RETURNING id::text,username,email,email_verified,COALESCE(github_login,''),role,disabled_at,created_at`, randomUUID(), slotUsername, slotEmail).
				Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.GitHubLogin, &user.Role, &user.DisabledAt, &user.CreatedAt)
		case err == nil:
			err = tx.QueryRow(ctx, `UPDATE users
				SET email=$2,password_hash=NULL,github_id=NULL,github_login=NULL,entra_tenant_id=NULL,entra_object_id=NULL,email_verified=TRUE,role='developer',disabled_at=NULL
				WHERE id=$1::uuid AND is_validation=TRUE
				RETURNING id::text,username,email,email_verified,COALESCE(github_login,''),role,disabled_at,created_at`, existingID, slotEmail).
				Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.GitHubLogin, &user.Role, &user.DisabledAt, &user.CreatedAt)
		default:
			return nil, fmt.Errorf("find validation identity %q: %w", slotUsername, err)
		}
		if err != nil {
			return nil, fmt.Errorf("ensure validation identity %q: %w", slotUsername, err)
		}
		users = append(users, user)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit validation user provisioning: %w", err)
	}
	return users, nil
}

// CreateValidationBrowserBootstraps creates short-lived, single-use browser
// session grants for the dedicated validation identity. Only SHA-256 hashes are
// persisted; the raw tokens are returned once to the authenticated worker.
func (s *Store) CreateValidationBrowserBootstraps(ctx context.Context, runID string, nextPaths []string, now time.Time) ([]string, error) {
	if len(nextPaths) == 0 || len(nextPaths) > 3 {
		return nil, fmt.Errorf("one to three validation browser bootstraps are required")
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin validation browser bootstrap creation: %w", err)
	}
	defer tx.Rollback(ctx)
	// The identity checked out for this run in ClaimAppValidation, not any
	// identity in the pool: every bootstrap this call mints must authenticate
	// as the one subject this run -- and only this run -- currently holds, so
	// concurrently running checks never share a subject.
	var userID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM users WHERE is_validation=TRUE AND disabled_at IS NULL AND role='developer' AND validation_run_id=$1::uuid`, runID).Scan(&userID); err != nil {
		return nil, fmt.Errorf("find validation identity for run: %w", err)
	}
	created := now.UTC()
	if _, err := tx.Exec(ctx, `DELETE FROM validation_browser_bootstraps WHERE expires_at<$1 OR consumed_at<$2`, created, created.Add(-24*time.Hour)); err != nil {
		return nil, fmt.Errorf("remove expired validation browser bootstraps: %w", err)
	}
	rawTokens := make([]string, 0, len(nextPaths))
	for _, nextPath := range nextPaths {
		raw, err := randomToken()
		if err != nil {
			return nil, err
		}
		hash := sha256.Sum256([]byte(raw))
		if _, err := tx.Exec(ctx, `INSERT INTO validation_browser_bootstraps (id,token_hash,validation_user_id,next_path,created_at,expires_at) VALUES ($1::uuid,$2,$3::uuid,$4,$5,$6)`, randomUUID(), hash[:], userID, nextPath, created, created.Add(validationBrowserBootstrapLifetime)); err != nil {
			return nil, fmt.Errorf("create validation browser bootstrap: %w", err)
		}
		rawTokens = append(rawTokens, raw)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit validation browser bootstraps: %w", err)
	}
	return rawTokens, nil
}

// ConsumeValidationBrowserBootstrap atomically exchanges one unexpired token
// for the validation identity and its prevalidated local destination.
func (s *Store) ConsumeValidationBrowserBootstrap(ctx context.Context, raw string, now time.Time) (User, string, error) {
	if !browserBootstrapTokenPattern.MatchString(raw) {
		return User{}, "", fmt.Errorf("validation browser bootstrap is unavailable")
	}
	hash := sha256.Sum256([]byte(raw))
	var user User
	var nextPath string
	err := s.db(ctx).QueryRow(ctx, `UPDATE validation_browser_bootstraps bootstrap
		SET consumed_at=$2
		FROM users
		WHERE bootstrap.token_hash=$1
		  AND bootstrap.consumed_at IS NULL
		  AND bootstrap.expires_at>$2
		  AND users.id=bootstrap.validation_user_id
		  AND users.is_validation=TRUE
		  AND users.disabled_at IS NULL
		  AND users.role='developer'
		RETURNING users.id::text,users.username,users.email,users.email_verified,COALESCE(users.github_login,''),users.role,users.disabled_at,users.created_at,bootstrap.next_path`, hash[:], now.UTC()).
		Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.GitHubLogin, &user.Role, &user.DisabledAt, &user.CreatedAt, &nextPath)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, "", fmt.Errorf("validation browser bootstrap is unavailable")
	}
	if err != nil {
		return User{}, "", fmt.Errorf("consume validation browser bootstrap: %w", err)
	}
	return user, nextPath, nil
}

func (s *Store) CreateInvitation(ctx context.Context, email string, role Role, invitedBy string, now time.Time) (string, Invitation, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || (role != RoleDeveloper && role != RoleAdmin) {
		return "", Invitation{}, invalidInput("valid email and role are required")
	}
	raw, err := randomToken()
	if err != nil {
		return "", Invitation{}, err
	}
	hash := sha256.Sum256([]byte(raw))
	invitation := Invitation{ID: randomUUID(), Email: email, Role: role, State: InvitationPending, CreatedAt: now.UTC(), ExpiresAt: now.UTC().Add(7 * 24 * time.Hour), InvitedBy: invitedBy}
	err = s.db(ctx).QueryRow(ctx, `INSERT INTO invitations (id,email,role,token_hash,invited_by,created_at,expires_at) VALUES ($1::uuid,$2,$3,$4,$5::uuid,$6,$7) RETURNING id::text`, invitation.ID, email, role, hash[:], nullable(invitedBy), now.UTC(), invitation.ExpiresAt).Scan(&invitation.ID)
	if err != nil {
		return "", Invitation{}, classifyWriteError("create invitation", err)
	}
	return raw, invitation, nil
}

// ErrInvitationNotAcceptable reports that the presented link matches no
// invitation that can still create an account.
var ErrInvitationNotAcceptable = errors.New("invitation can no longer be accepted")

// AcceptInvitation claims the invitation and creates its account in one
// transaction. Claiming first and creating afterwards would spend the
// invitation on a username that was already taken, leaving the recipient with
// a link that reports itself as already used and no account to sign in to.
func (s *Store) AcceptInvitation(ctx context.Context, raw, username, password string, now time.Time) (User, error) {
	username, credential, err := passwordCredential(username, password)
	if err != nil {
		return User{}, err
	}
	tokenHash := sha256.Sum256([]byte(raw))
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return User{}, fmt.Errorf("begin invitation acceptance: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var email string
	var role Role
	err = tx.QueryRow(ctx, `UPDATE invitations SET accepted_at=$2 WHERE token_hash=$1 AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at>$2 RETURNING email,role`, tokenHash[:], now.UTC()).Scan(&email, &role)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrInvitationNotAcceptable
	}
	if err != nil {
		return User{}, fmt.Errorf("claim invitation: %w", err)
	}
	user, err := insertUser(ctx, tx, randomUUID(), username, strings.ToLower(strings.TrimSpace(email)), true, credential, nil, "", role)
	if err != nil {
		return User{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, fmt.Errorf("commit invitation acceptance: %w", err)
	}
	return user, nil
}

// ErrInvitationNotRevocable reports that no unaccepted, unrevoked invitation
// matches the requested identifier.
var ErrInvitationNotRevocable = errors.New("active invitation not found")

func (s *Store) RevokeInvitation(ctx context.Context, id string, now time.Time) error {
	command, err := s.db(ctx).Exec(ctx, `UPDATE invitations SET revoked_at=$2 WHERE id=$1::uuid AND accepted_at IS NULL AND revoked_at IS NULL`, id, now.UTC())
	if err != nil {
		return fmt.Errorf("revoke invitation: %w", err)
	}
	if command.RowsAffected() != 1 {
		return ErrInvitationNotRevocable
	}
	return nil
}

// InvitationState reports whether a raw invitation token can still create an
// account, so a recipient learns why a link does not work instead of being
// told only that it failed. An unknown token is reported as expired, which
// reveals nothing about whether it ever existed.
func (s *Store) InvitationState(ctx context.Context, raw string, now time.Time) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return InvitationExpired, nil
	}
	hash := sha256.Sum256([]byte(raw))
	var invitation Invitation
	err := s.db(ctx).QueryRow(ctx, `SELECT expires_at,accepted_at,revoked_at FROM invitations WHERE token_hash=$1`, hash[:]).
		Scan(&invitation.ExpiresAt, &invitation.AcceptedAt, &invitation.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return InvitationExpired, nil
	}
	if err != nil {
		return "", fmt.Errorf("read invitation state: %w", err)
	}
	return invitationState(invitation, now), nil
}

// ListInvitations reports every invitation and its current state, newest
// first. The single-use token is stored only as a hash and is never
// returned; an operator who needs a new link revokes and re-invites.
func (s *Store) ListInvitations(ctx context.Context, now time.Time, page Page) ([]Invitation, int, error) {
	page = page.normalized()
	var total int
	if err := s.db(ctx).QueryRow(ctx, `SELECT count(*) FROM invitations`).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count invitations: %w", err)
	}
	rows, err := s.db(ctx).Query(ctx, `SELECT id::text,email,role,created_at,expires_at,accepted_at,revoked_at,COALESCE(invited_by::text,'') FROM invitations ORDER BY created_at DESC, id LIMIT $1 OFFSET $2`, page.Limit, page.Offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list invitations: %w", err)
	}
	defer rows.Close()
	var invitations []Invitation
	for rows.Next() {
		var invitation Invitation
		if err := rows.Scan(&invitation.ID, &invitation.Email, &invitation.Role, &invitation.CreatedAt, &invitation.ExpiresAt, &invitation.AcceptedAt, &invitation.RevokedAt, &invitation.InvitedBy); err != nil {
			return nil, 0, fmt.Errorf("scan invitation: %w", err)
		}
		invitation.State = invitationState(invitation, now)
		invitations = append(invitations, invitation)
	}
	return invitations, total, rows.Err()
}

// rowQuerier is satisfied by both the pool and a transaction, so one account
// insert serves the standalone path and the invitation claim that has to roll
// the invitation back when the chosen username is refused.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func insertUser(ctx context.Context, db rowQuerier, id, username, email string, emailVerified bool, hash []byte, githubID *int64, githubLogin string, role Role) (User, error) {
	var user User
	err := db.QueryRow(ctx, `INSERT INTO users (id,username,email,email_verified,password_hash,github_id,github_login,role,created_at)
	VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,$8,now()) RETURNING id::text,username,email,email_verified,COALESCE(github_login,''),CASE WHEN github_id IS NOT NULL THEN 'github' WHEN entra_object_id IS NOT NULL THEN 'entra' ELSE 'local' END,role,disabled_at,created_at`, id, username, email, emailVerified, hash, githubID, nullable(githubLogin), role).
		Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.GitHubLogin, &user.IdentitySource, &user.Role, &user.DisabledAt, &user.CreatedAt)
	if err != nil {
		return User{}, classifyWriteError("create user", err)
	}
	user.FederatedIdentity = federatedIdentityLabel(user.IdentitySource, user.GitHubLogin)
	return user, nil
}

// Reasons a sign-in was refused. The person is always told the same thing, so
// an attacker learns nothing from the response; the reason exists so an
// operator reading the audit log can tell a disabled account from a typo.
const (
	SignInReasonUnknownUser = "unknown username"
	SignInReasonDisabled    = "account is disabled"
	SignInReasonNoPassword  = "account has no password credential"
	SignInReasonWrongSecret = "password did not match"
	SignInReasonUnavailable = "the account store could not be read"
)

// AuthenticatePassword verifies a local credential. On refusal it returns one
// opaque error for the caller to show and a reason for the audit record; the
// two must not be conflated.
func (s *Store) AuthenticatePassword(ctx context.Context, username, password string) (User, string, error) {
	var user User
	var hash []byte
	err := s.db(ctx).QueryRow(ctx, `SELECT id::text,username,email,email_verified,COALESCE(github_login,''),CASE WHEN github_id IS NOT NULL THEN 'github' WHEN entra_object_id IS NOT NULL THEN 'entra' ELSE 'local' END,role,disabled_at,created_at,password_hash FROM users WHERE username=$1 AND is_validation=FALSE`, strings.TrimSpace(username)).
		Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.GitHubLogin, &user.IdentitySource, &user.Role, &user.DisabledAt, &user.CreatedAt, &hash)
	refused := fmt.Errorf("invalid username or password")
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		equalizePasswordTiming(password)
		return User{}, SignInReasonUnknownUser, refused
	case err != nil:
		return User{}, SignInReasonUnavailable, refused
	case user.DisabledAt != nil:
		equalizePasswordTiming(password)
		return User{}, SignInReasonDisabled, refused
	case len(hash) == 0:
		equalizePasswordTiming(password)
		return User{}, SignInReasonNoPassword, refused
	case bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil:
		return User{}, SignInReasonWrongSecret, refused
	}
	user.FederatedIdentity = federatedIdentityLabel(user.IdentitySource, user.GitHubLogin)
	return user, "", nil
}

// Password sign-in throttling. Within PasswordFailureWindow, a username that
// has failed PasswordFailuresPerUsername times, or an address that has failed
// PasswordFailuresPerAddress times, is refused before any password is
// checked. The counts come from the durable audit record, so every Shauth
// instance enforces the same limit and a restart does not reset it.
const (
	PasswordFailureWindow       = 15 * time.Minute
	PasswordFailuresPerUsername = 10
	PasswordFailuresPerAddress  = 50
)

// PasswordSignInThrottled reports whether a password attempt for username
// from address must be refused without checking the password.
func (s *Store) PasswordSignInThrottled(ctx context.Context, username string, address net.IP, now time.Time) (bool, error) {
	since := now.UTC().Add(-PasswordFailureWindow)
	var byUsername, byAddress int
	if err := s.db(ctx).QueryRow(ctx, `SELECT
		(SELECT count(*) FROM audit_events WHERE event_type='sign_in.failed' AND details->>'method'='password' AND details->>'username'=$1 AND created_at>$3),
		(SELECT count(*) FROM audit_events WHERE event_type='sign_in.failed' AND details->>'method'='password' AND $2::inet IS NOT NULL AND remote_address=$2::inet AND created_at>$3)`,
		strings.TrimSpace(username), addressParameter(address), since).Scan(&byUsername, &byAddress); err != nil {
		return true, fmt.Errorf("count recent password failures: %w", err)
	}
	return byUsername >= PasswordFailuresPerUsername || byAddress >= PasswordFailuresPerAddress, nil
}

func addressParameter(address net.IP) any {
	if address == nil {
		return nil
	}
	return address.String()
}

// timingReferenceHash is compared against on every refusal that would
// otherwise skip bcrypt, so the response time does not reveal whether a
// username exists, is disabled, or has no password.
var timingReferenceHash = sync.OnceValue(func() []byte {
	hash, err := bcrypt.GenerateFromPassword([]byte("shauth timing reference"), bcrypt.DefaultCost)
	if err != nil {
		panic(fmt.Sprintf("create bcrypt timing reference: %v", err))
	}
	return hash
})

func equalizePasswordTiming(password string) {
	_ = bcrypt.CompareHashAndPassword(timingReferenceHash(), []byte(password))
}

// FindOrCreateGitHubUser signs a GitHub account in by its numeric ID,
// bringing the recorded login, verified email and role up to date. It reports
// whether the account lost its administrator role, so the caller can end the
// sessions and tokens that still carry it.
func (s *Store) FindOrCreateGitHubUser(ctx context.Context, githubID int64, login, email string, role Role) (User, bool, error) {
	login = strings.TrimSpace(login)
	email = strings.ToLower(strings.TrimSpace(email))
	if githubID <= 0 || login == "" {
		return User{}, false, fmt.Errorf("GitHub account must provide an ID and a login")
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return User{}, false, fmt.Errorf("begin GitHub sign-in: %w", err)
	}
	defer tx.Rollback(ctx)
	// GitHub gives a login up when its account is renamed and may hand it to
	// someone else. The account that now holds it is the one signing in, so
	// the login is released from whichever account recorded it before.
	if _, err := tx.Exec(ctx, `UPDATE users SET github_login=NULL WHERE lower(github_login)=lower($1) AND github_id IS DISTINCT FROM $2`, login, githubID); err != nil {
		return User{}, false, fmt.Errorf("release renamed GitHub login: %w", err)
	}
	var user User
	err = tx.QueryRow(ctx, `SELECT id::text,username,email,email_verified,COALESCE(github_login,''),role,disabled_at,created_at FROM users WHERE github_id=$1 FOR UPDATE`, githubID).
		Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.GitHubLogin, &user.Role, &user.DisabledAt, &user.CreatedAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return User{}, false, fmt.Errorf("find GitHub user: %w", err)
	}
	if err == nil {
		if user.DisabledAt != nil {
			return User{}, false, ErrUserInactive
		}
		demoted := (user.Role == RoleAdmin && role != RoleAdmin) || (user.Role != RoleApplicant && role == RoleApplicant)
		if user.Role != role || user.Email != email || !user.EmailVerified || user.GitHubLogin != login {
			if email == "" {
				email = user.Email
			}
			if _, err := tx.Exec(ctx, `UPDATE users SET role=$2,email=$3,email_verified=TRUE,github_login=$4 WHERE id=$1::uuid`, user.ID, role, email, login); err != nil {
				return User{}, false, classifyWriteError("synchronize GitHub user", err)
			}
			user.Role, user.Email, user.EmailVerified, user.GitHubLogin = role, email, true, login
		}
		if err := tx.Commit(ctx); err != nil {
			return User{}, false, fmt.Errorf("commit GitHub sign-in: %w", err)
		}
		return user, demoted, nil
	}
	if email == "" {
		return User{}, false, fmt.Errorf("GitHub account must provide a verified email")
	}
	// The username starts as the login. A login GitHub reassigned after a
	// rename can still be another account's username here, so the new
	// account is named by its permanent ID instead of failing to sign in.
	username := login
	var taken bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username=$1)`, login).Scan(&taken); err != nil {
		return User{}, false, fmt.Errorf("check GitHub username: %w", err)
	}
	if taken {
		username = fmt.Sprintf("github-%d", githubID)
	}
	user, err = insertUser(ctx, tx, randomUUID(), username, email, true, nil, &githubID, login, role)
	if err != nil {
		return User{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, false, fmt.Errorf("commit GitHub sign-in: %w", err)
	}
	return user, false, nil
}

func (s *Store) FindOrCreateEntraUser(ctx context.Context, tenantID, objectID, username, email string, emailVerified bool) (User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	username = strings.TrimSpace(username)
	if tenantID == "" || objectID == "" || email == "" || username == "" {
		return User{}, fmt.Errorf("Microsoft Entra ID account must provide tenant, object, username, and email claims")
	}
	var user User
	err := s.db(ctx).QueryRow(ctx, `UPDATE users SET email_verified=CASE WHEN email=$3 THEN email_verified OR $4 ELSE $4 END,email=$3 WHERE entra_tenant_id=$1::uuid AND entra_object_id=$2::uuid RETURNING id::text,username,email,email_verified,COALESCE(github_login,''),role,disabled_at,created_at`, tenantID, objectID, email, emailVerified).
		Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.GitHubLogin, &user.Role, &user.DisabledAt, &user.CreatedAt)
	if err == nil {
		if user.DisabledAt != nil {
			return User{}, fmt.Errorf("user is disabled")
		}
		return user, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return User{}, fmt.Errorf("find Microsoft Entra ID user: %w", err)
	}
	// Linking by email trusts the address on both sides: Entra must verify
	// the claim it sent, and the existing account's address must itself be
	// verified. A mutable, unverified mail attribute or UPN that happens to
	// equal another account's address must never inherit that account. A
	// GitHub account is never linked: its email is whatever GitHub last
	// reported, and its role follows GitHub's access rules, which an Entra
	// sign-in would bypass.
	err = s.db(ctx).QueryRow(ctx, `UPDATE users SET entra_tenant_id=$2::uuid,entra_object_id=$3::uuid,email_verified=email_verified OR $4 WHERE email=$1 AND $4 AND email_verified AND entra_tenant_id IS NULL AND github_id IS NULL AND disabled_at IS NULL AND is_validation=FALSE RETURNING id::text,username,email,email_verified,COALESCE(github_login,''),role,disabled_at,created_at`, email, tenantID, objectID, emailVerified).
		Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.GitHubLogin, &user.Role, &user.DisabledAt, &user.CreatedAt)
	if err == nil {
		return user, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return User{}, fmt.Errorf("link Microsoft Entra ID user: %w", err)
	}
	id := randomUUID()
	err = s.db(ctx).QueryRow(ctx, `INSERT INTO users (id,username,email,email_verified,password_hash,role,entra_tenant_id,entra_object_id,created_at) VALUES ($1::uuid,$2,$3,$4,NULL,'developer',$5::uuid,$6::uuid,now()) RETURNING id::text,username,email,email_verified,COALESCE(github_login,''),role,disabled_at,created_at`, id, username, email, emailVerified, tenantID, objectID).
		Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.GitHubLogin, &user.Role, &user.DisabledAt, &user.CreatedAt)
	if err != nil {
		return User{}, fmt.Errorf("create Microsoft Entra ID user: %w", err)
	}
	return user, nil
}

func (s *Store) CreateSession(ctx context.Context, userID, userAgent string, remoteIP net.IP, now time.Time) (string, Session, error) {
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return "", Session{}, err
	}
	raw, err := randomToken()
	if err != nil {
		return "", Session{}, err
	}
	tokenHash := sha256.Sum256([]byte(raw))
	id := randomUUID()
	expiry := now.UTC().Add(policy.BrowserAbsoluteLifetime)
	var session Session
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return "", Session{}, fmt.Errorf("begin session creation: %w", err)
	}
	defer tx.Rollback(ctx)
	if err := lockActiveUser(ctx, tx, userID); err != nil {
		return "", Session{}, err
	}
	err = tx.QueryRow(ctx, `INSERT INTO sessions (id,user_id,browser_token_hash,created_at,last_seen_at,expires_at,user_agent,remote_address)
	VALUES ($1::uuid,$2::uuid,$3,$4,$4,$5,$6,$7) RETURNING id::text,user_id::text,created_at,last_seen_at,expires_at,revoked_at,user_agent,remote_address`, id, userID, tokenHash[:], now.UTC(), expiry, userAgent, remoteIP).
		Scan(&session.ID, &session.UserID, &session.CreatedAt, &session.LastSeen, &session.ExpiresAt, &session.RevokedAt, &session.UserAgent, &session.RemoteIP)
	if err != nil {
		return "", Session{}, fmt.Errorf("create session: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", Session{}, fmt.Errorf("commit session creation: %w", err)
	}
	return raw, session, nil
}

func (s *Store) CurrentUser(ctx context.Context, raw string, now time.Time) (User, Session, error) {
	return s.currentUser(ctx, raw, now, true)
}

// PeekCurrentUser authenticates a browser session without recording
// activity. Background requests a page makes on its own, such as status
// polling, must not keep an unattended session from reaching its idle
// timeout.
func (s *Store) PeekCurrentUser(ctx context.Context, raw string, now time.Time) (User, Session, error) {
	return s.currentUser(ctx, raw, now, false)
}

func (s *Store) currentUser(ctx context.Context, raw string, now time.Time, touch bool) (User, Session, error) {
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return User{}, Session{}, err
	}
	hash := sha256.Sum256([]byte(raw))
	var user User
	var session Session
	err = s.db(ctx).QueryRow(ctx, `SELECT u.id::text,u.username,u.email,u.email_verified,COALESCE(u.github_login,''),u.role,u.disabled_at,u.created_at,s.id::text,s.user_id::text,s.created_at,s.last_seen_at,s.expires_at,s.revoked_at,s.user_agent,s.remote_address
	FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.browser_token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>$2 AND s.last_seen_at>$3 AND u.disabled_at IS NULL`, hash[:], now.UTC(), now.UTC().Add(-policy.BrowserIdleTimeout)).
		Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.GitHubLogin, &user.Role, &user.DisabledAt, &user.CreatedAt, &session.ID, &session.UserID, &session.CreatedAt, &session.LastSeen, &session.ExpiresAt, &session.RevokedAt, &session.UserAgent, &session.RemoteIP)
	if err != nil {
		return User{}, Session{}, fmt.Errorf("read active session: %w", err)
	}
	if !touch {
		return user, session, nil
	}
	_, err = s.db(ctx).Exec(ctx, `UPDATE sessions SET last_seen_at=$2 WHERE id=$1::uuid`, session.ID, now.UTC())
	if err != nil {
		return User{}, Session{}, fmt.Errorf("touch session: %w", err)
	}
	session.LastSeen = now.UTC()
	return user, session, nil
}

// ListUsers reports one bounded page of accounts matching the query, newest
// first, with the total number of matches so a caller can page through them.
func (s *Store) ListUsers(ctx context.Context, query string, page Page) ([]User, int, error) {
	page = page.normalized()
	query = strings.TrimSpace(query)
	var total int
	if err := s.db(ctx).QueryRow(ctx, `SELECT count(*) FROM users WHERE username ILIKE '%' || $1 || '%' OR email ILIKE '%' || $1 || '%' OR COALESCE(github_login,'') ILIKE '%' || $1 || '%'`, query).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count users: %w", err)
	}
	rows, err := s.db(ctx).Query(ctx, `SELECT id::text,username,email,email_verified,COALESCE(github_login,''),CASE WHEN github_id IS NOT NULL THEN 'github' WHEN entra_object_id IS NOT NULL THEN 'entra' ELSE 'local' END,role,disabled_at,created_at FROM users WHERE username ILIKE '%' || $1 || '%' OR email ILIKE '%' || $1 || '%' OR COALESCE(github_login,'') ILIKE '%' || $1 || '%' ORDER BY created_at DESC, id LIMIT $2 OFFSET $3`, query, page.Limit, page.Offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.EmailVerified, &u.GitHubLogin, &u.IdentitySource, &u.Role, &u.DisabledAt, &u.CreatedAt); err != nil {
			return nil, 0, err
		}
		u.FederatedIdentity = federatedIdentityLabel(u.IdentitySource, u.GitHubLogin)
		users = append(users, u)
	}
	return users, total, rows.Err()
}

func federatedIdentityLabel(source, githubLogin string) string {
	switch source {
	case IdentitySourceGitHub:
		if githubLogin == "" {
			// The login was renamed and since claimed by another account;
			// the current one is recorded at this account's next sign-in.
			return "GitHub"
		}
		return "GitHub: " + githubLogin
	case IdentitySourceEntra:
		return "Microsoft Entra ID"
	default:
		return "Local account"
	}
}

// InvalidInputError reports a caller-supplied value the store rejected. It is
// distinct from an infrastructure failure so a caller can answer "your
// request is wrong" without reporting a database outage as a client error,
// and without echoing internal database detail.
type InvalidInputError struct {
	cause error
	// Field names the form field the rejection is about, when there is
	// one, so a form can show the message beside that field.
	Field string
}

func (err InvalidInputError) Error() string {
	if err.cause == nil {
		return "invalid input"
	}
	return err.cause.Error()
}
func (err InvalidInputError) Unwrap() error { return err.cause }

func invalidInput(format string, args ...any) error {
	return InvalidInputError{cause: fmt.Errorf(format, args...)}
}

// Invalid reports a caller-supplied value that the caller must correct. It
// lets code outside this package raise the same rejection the store raises,
// so every transport classifies it identically.
func Invalid(format string, args ...any) error { return invalidInput(format, args...) }

// InvalidField is Invalid for a rejection about one named form field.
func InvalidField(field, format string, args ...any) error {
	return InvalidInputError{cause: fmt.Errorf(format, args...), Field: field}
}

func invalidField(field, format string, args ...any) error {
	return InvalidField(field, format, args...)
}

// ErrUserInactive reports an operation that needs an enabled account but
// found it disabled or absent.
var ErrUserInactive = errors.New("the account is disabled or does not exist")

// ErrLogoutSessionInactive reports that the browser session asking to sign
// out had already ended, typically because the same sign-out was submitted
// twice and the first request finished it.
var ErrLogoutSessionInactive = errors.New("logout browser session is not active")

// ErrAlreadyExists reports that a uniqueness constraint rejected the record.
var ErrAlreadyExists = errors.New("record already exists")

// classifyWriteError maps a PostgreSQL unique-constraint violation onto
// ErrAlreadyExists so callers can answer 409 instead of leaking the
// constraint name and SQLSTATE of the underlying database.
func classifyWriteError(context string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return fmt.Errorf("%s: %w", context, ErrAlreadyExists)
	}
	return fmt.Errorf("%s: %w", context, err)
}

// Page bounds a listing. A zero Limit means the caller accepts the store's
// default window rather than the whole table, because an unbounded list is a
// denial-of-service waiting for the directory to grow.
type Page struct {
	Limit  int
	Offset int
}

const defaultPageLimit = 100
const maximumPageLimit = 500

func (page Page) normalized() Page {
	if page.Limit <= 0 {
		page.Limit = defaultPageLimit
	}
	if page.Limit > maximumPageLimit {
		page.Limit = maximumPageLimit
	}
	if page.Offset < 0 {
		page.Offset = 0
	}
	return page
}

// ErrUserNotFound reports that no account matches the requested identifier.
var ErrUserNotFound = errors.New("user not found")

// ErrValidationUserProtected reports that the dedicated browser-validation
// identity may not be disabled. Disabling it would stop every application
// validation without containing a real account.
var ErrValidationUserProtected = errors.New("the validation identity cannot be disabled")

// DisableUser contains an account in one transaction: it ends every active
// browser session and marks the account disabled, so a compromised credential
// cannot simply sign in again. It
// returns the correlated Ory Hydra login sessions the caller must also
// revoke. Disabling an already disabled account is a no-op that still
// reports the remaining provider sessions, so a failed revocation can be
// retried safely.
func (s *Store) DisableUser(ctx context.Context, userID string, now time.Time) ([]string, error) {
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin account disable: %w", err)
	}
	defer tx.Rollback(ctx)
	var isValidation bool
	// The account is locked without requiring disabled_at IS NULL, because
	// lockActiveUser would refuse the retry of an already disabled account.
	if err := tx.QueryRow(ctx, `SELECT is_validation FROM users WHERE id=$1::uuid FOR UPDATE`, userID).Scan(&isValidation); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("lock account for disable: %w", err)
	}
	if isValidation {
		return nil, ErrValidationUserProtected
	}
	rows, err := tx.Query(ctx, `SELECT id::text FROM sessions WHERE user_id=$1::uuid AND revoked_at IS NULL ORDER BY id FOR UPDATE`, userID)
	if err != nil {
		return nil, fmt.Errorf("snapshot account sessions for disable: %w", err)
	}
	var sessionIDs []string
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan account session for disable: %w", err)
		}
		sessionIDs = append(sessionIDs, sessionID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("snapshot account sessions for disable: %w", err)
	}
	// Provider sessions are collected for every browser session the account
	// ever had, not only the ones revoked by this call, so retrying after a
	// failed Ory Hydra revocation still reports the sessions to remove.
	hydraRows, err := tx.Query(ctx, `SELECT DISTINCT h.hydra_session_id
	FROM hydra_login_sessions h JOIN sessions s ON s.id=h.browser_session_id
	WHERE s.user_id=$1::uuid ORDER BY h.hydra_session_id`, userID)
	if err != nil {
		return nil, fmt.Errorf("snapshot account Ory Hydra login sessions: %w", err)
	}
	var hydraSessionIDs []string
	for hydraRows.Next() {
		var hydraSessionID string
		if err := hydraRows.Scan(&hydraSessionID); err != nil {
			hydraRows.Close()
			return nil, fmt.Errorf("scan account Ory Hydra login session: %w", err)
		}
		hydraSessionIDs = append(hydraSessionIDs, hydraSessionID)
	}
	hydraRows.Close()
	if err := hydraRows.Err(); err != nil {
		return nil, fmt.Errorf("snapshot account Ory Hydra login sessions: %w", err)
	}
	if err := revokeSessionSnapshot(ctx, tx, sessionIDs, now); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET disabled_at=COALESCE(disabled_at,$2) WHERE id=$1::uuid`, userID, now.UTC()); err != nil {
		return nil, fmt.Errorf("disable account: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit account disable: %w", err)
	}
	return hydraSessionIDs, nil
}

// EnableUser restores a disabled account. It grants no session; the account
// holder must authenticate again.
func (s *Store) EnableUser(ctx context.Context, userID string, now time.Time) error {
	command, err := s.db(ctx).Exec(ctx, `UPDATE users SET disabled_at=NULL WHERE id=$1::uuid`, userID)
	if err != nil {
		return fmt.Errorf("enable account: %w", err)
	}
	if command.RowsAffected() != 1 {
		return ErrUserNotFound
	}
	return nil
}

func (s *Store) UserByID(ctx context.Context, id string) (User, error) {
	var user User
	err := s.db(ctx).QueryRow(ctx, `SELECT id::text,username,email,email_verified,COALESCE(github_login,''),CASE WHEN github_id IS NOT NULL THEN 'github' WHEN entra_object_id IS NOT NULL THEN 'entra' ELSE 'local' END,role,disabled_at,created_at FROM users WHERE id=$1::uuid`, id).
		Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.GitHubLogin, &user.IdentitySource, &user.Role, &user.DisabledAt, &user.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("read user: %w", err)
	}
	user.FederatedIdentity = federatedIdentityLabel(user.IdentitySource, user.GitHubLogin)
	return user, nil
}

// ListSessions reports one bounded page of an account's sessions, newest
// first, with the total so a caller can page through a long history.
func (s *Store) ListSessions(ctx context.Context, userID string, page Page) ([]Session, int, error) {
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return nil, 0, err
	}
	page = page.normalized()
	var total int
	if err := s.db(ctx).QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1::uuid`, userID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count sessions: %w", err)
	}
	rows, err := s.db(ctx).Query(ctx, `SELECT id::text,user_id::text,created_at,last_seen_at,expires_at,revoked_at,user_agent,remote_address FROM sessions WHERE user_id=$1::uuid ORDER BY created_at DESC, id LIMIT $2 OFFSET $3`, userID, page.Limit, page.Offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close()
	var sessions []Session
	for rows.Next() {
		var v Session
		if err := rows.Scan(&v.ID, &v.UserID, &v.CreatedAt, &v.LastSeen, &v.ExpiresAt, &v.RevokedAt, &v.UserAgent, &v.RemoteIP); err != nil {
			return nil, 0, err
		}
		now := time.Now().UTC()
		v.Active = v.RevokedAt == nil && v.ExpiresAt.After(now) && v.LastSeen.After(now.Add(-policy.BrowserIdleTimeout))
		sessions = append(sessions, v)
	}
	return sessions, total, rows.Err()
}

// SessionFilter narrows a listing of sessions across every account.
type SessionFilter struct {
	// UserID limits the answer to one account.
	UserID string
	// ActiveOnly drops sessions that are revoked, expired, or idle past
	// the policy. Answering the question "who is signed in right now"
	// should not mean reading every session ever created.
	ActiveOnly bool
	// Since limits the answer to sessions created at or after this time.
	Since time.Time
}

// AccountSession is one session with the account it belongs to, so a listing
// across accounts does not need a lookup per row to be readable.
type AccountSession struct {
	Session  Session
	Username string
	Email    string
	Role     Role
}

// ListAllSessions reports sessions across every account, newest first. There
// was no way to ask who is signed in service-wide: the only listing was per
// account, which means knowing the account first.
func (s *Store) ListAllSessions(ctx context.Context, filter SessionFilter, page Page) ([]AccountSession, int, error) {
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return nil, 0, err
	}
	page = page.normalized()
	if filter.UserID != "" && !identifierPattern.MatchString(filter.UserID) {
		return nil, 0, ErrUserNotFound
	}
	now := time.Now().UTC()
	idleFrom := now.Add(-policy.BrowserIdleTimeout)
	// One predicate serves the count and the page, so the total can never
	// describe a different set of rows than the page it accompanies.
	const where = `WHERE ($1::uuid IS NULL OR s.user_id=$1::uuid)
		AND ($2::timestamptz IS NULL OR s.created_at>=$2)
		AND (NOT $3::boolean OR (s.revoked_at IS NULL AND s.expires_at>$4 AND s.last_seen_at>$5))`
	var user, since any
	if filter.UserID != "" {
		user = filter.UserID
	}
	if !filter.Since.IsZero() {
		since = filter.Since.UTC()
	}
	var total int
	if err := s.db(ctx).QueryRow(ctx, `SELECT count(*) FROM sessions s `+where, user, since, filter.ActiveOnly, now, idleFrom).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count sessions: %w", err)
	}
	rows, err := s.db(ctx).Query(ctx, `SELECT s.id::text,s.user_id::text,s.created_at,s.last_seen_at,s.expires_at,s.revoked_at,s.user_agent,s.remote_address,u.username,u.email,u.role
		FROM sessions s JOIN users u ON u.id=s.user_id `+where+`
		ORDER BY s.created_at DESC, s.id LIMIT $6 OFFSET $7`, user, since, filter.ActiveOnly, now, idleFrom, page.Limit, page.Offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close()
	sessions := make([]AccountSession, 0, page.Limit)
	for rows.Next() {
		var listed AccountSession
		if err := rows.Scan(&listed.Session.ID, &listed.Session.UserID, &listed.Session.CreatedAt, &listed.Session.LastSeen,
			&listed.Session.ExpiresAt, &listed.Session.RevokedAt, &listed.Session.UserAgent, &listed.Session.RemoteIP,
			&listed.Username, &listed.Email, &listed.Role); err != nil {
			return nil, 0, fmt.Errorf("scan session: %w", err)
		}
		listed.Session.Active = listed.Session.RevokedAt == nil && listed.Session.ExpiresAt.After(now) && listed.Session.LastSeen.After(idleFrom)
		sessions = append(sessions, listed)
	}
	return sessions, total, rows.Err()
}

func (s *Store) RecordHydraLoginSession(ctx context.Context, browserSessionID, hydraSessionID string, now time.Time) error {
	if strings.TrimSpace(browserSessionID) == "" || strings.TrimSpace(hydraSessionID) == "" {
		return fmt.Errorf("browser and Ory Hydra session IDs are required")
	}
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return err
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin Ory Hydra session recording: %w", err)
	}
	defer tx.Rollback(ctx)
	observed := now.UTC()
	idleCutoff := observed.Add(-policy.BrowserIdleTimeout)
	var userID string
	if err := tx.QueryRow(ctx, `SELECT user_id::text FROM sessions WHERE id=$1::uuid`, browserSessionID).Scan(&userID); err != nil {
		return fmt.Errorf("find Ory Hydra browser session: %w", err)
	}
	if err := lockActiveUser(ctx, tx, userID); err != nil {
		return err
	}
	var activeSessionID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM sessions
		WHERE id=$1::uuid AND user_id=$2::uuid AND revoked_at IS NULL
		  AND expires_at>$3 AND last_seen_at>$4
		FOR UPDATE`, browserSessionID, userID, observed, idleCutoff).Scan(&activeSessionID); err != nil {
		return fmt.Errorf("lock active Ory Hydra browser session: %w", err)
	}
	command, err := tx.Exec(ctx, `INSERT INTO hydra_login_sessions (hydra_session_id,browser_session_id,created_at)
	VALUES ($1,$2::uuid,$3)
	ON CONFLICT (hydra_session_id) DO NOTHING`, hydraSessionID, activeSessionID, observed)
	if err != nil {
		return fmt.Errorf("record Ory Hydra login session: %w", err)
	}
	if command.RowsAffected() == 0 {
		var existingBrowserID, existingUserID string
		var existingRevokedAt *time.Time
		var existingExpiresAt, existingLastSeenAt time.Time
		if err := tx.QueryRow(ctx, `SELECT h.browser_session_id::text,s.user_id::text,s.revoked_at,s.expires_at,s.last_seen_at
			FROM hydra_login_sessions h JOIN sessions s ON s.id=h.browser_session_id
			WHERE h.hydra_session_id=$1
			FOR UPDATE OF h,s`, hydraSessionID).
			Scan(&existingBrowserID, &existingUserID, &existingRevokedAt, &existingExpiresAt, &existingLastSeenAt); err != nil {
			return fmt.Errorf("find existing Ory Hydra session correlation: %w", err)
		}
		sameBrowser := existingBrowserID == activeSessionID
		staleSameUserBrowser := existingUserID == userID &&
			(existingRevokedAt != nil || !existingExpiresAt.After(observed) || !existingLastSeenAt.After(idleCutoff))
		if !sameBrowser && !staleSameUserBrowser {
			return fmt.Errorf("Ory Hydra session is already correlated with another browser")
		}
		if _, err := tx.Exec(ctx, `UPDATE hydra_login_sessions
			SET browser_session_id=$2::uuid,created_at=$3
			WHERE hydra_session_id=$1`, hydraSessionID, activeSessionID, observed); err != nil {
			return fmt.Errorf("refresh Ory Hydra login session correlation: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit Ory Hydra session recording: %w", err)
	}
	return nil
}

// ProviderSessionAccount reports the account behind an Ory Hydra login
// session and whether the Shauth browser session it is correlated with is
// still in force. A session ended by its owner, an administrator or a logout
// is no longer in force even though Hydra may still hold tokens issued under
// it; a session that merely aged out of the browser's idle or absolute limit
// still is, because applications keep their own sessions after the person
// stops visiting Shauth. ErrSessionNotFound means no browser session was ever
// correlated with this provider session.
func (s *Store) ProviderSessionAccount(ctx context.Context, hydraSessionID string) (string, bool, error) {
	var userID string
	var revokedAt *time.Time
	err := s.db(ctx).QueryRow(ctx, `SELECT s.user_id::text,s.revoked_at FROM hydra_login_sessions h JOIN sessions s ON s.id=h.browser_session_id WHERE h.hydra_session_id=$1`, hydraSessionID).Scan(&userID, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, ErrSessionNotFound
	}
	if err != nil {
		return "", false, fmt.Errorf("read provider session correlation: %w", err)
	}
	return userID, revokedAt == nil, nil
}

// RevalidateSession fences an accepted provider operation against concurrent
// browser logout. It takes the same user-row lock as session creation and
// logout snapshotting, then verifies the exact browser session remains active.
func (s *Store) RevalidateSession(ctx context.Context, userID, browserSessionID string, now time.Time) error {
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return err
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin browser session revalidation: %w", err)
	}
	defer tx.Rollback(ctx)
	if err := lockActiveUser(ctx, tx, userID); err != nil {
		return err
	}
	var activeSessionID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM sessions
		WHERE id=$1::uuid AND user_id=$2::uuid AND revoked_at IS NULL
		  AND expires_at>$3 AND last_seen_at>$4
		FOR UPDATE`, browserSessionID, userID, now.UTC(), now.UTC().Add(-policy.BrowserIdleTimeout)).Scan(&activeSessionID); err != nil {
		return fmt.Errorf("revalidate active browser session: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit browser session revalidation: %w", err)
	}
	return nil
}

// CreateLogoutCorrelationGrant persists the exact provider-session snapshot
// needed to finish a browser logout after the local Shauth session is revoked.
// Only the SHA-256 token digest is stored; the raw token is returned once for a
// narrowly scoped browser cookie.
func (s *Store) CreateLogoutCorrelationGrant(ctx context.Context, subjectID, browserSessionID, expectedHydraSessionID, managedClientID string, now time.Time) (string, LogoutCorrelationGrant, error) {
	if strings.TrimSpace(subjectID) == "" || (strings.TrimSpace(browserSessionID) == "" && strings.TrimSpace(expectedHydraSessionID) == "") {
		return "", LogoutCorrelationGrant{}, fmt.Errorf("logout subject and browser or Ory Hydra session is required")
	}
	raw, err := randomToken()
	if err != nil {
		return "", LogoutCorrelationGrant{}, err
	}
	hash := sha256.Sum256([]byte(raw))
	created := now.UTC()
	grantID := randomUUID()
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return "", LogoutCorrelationGrant{}, fmt.Errorf("begin logout correlation grant: %w", err)
	}
	defer tx.Rollback(ctx)
	if err := lockActiveUser(ctx, tx, subjectID); err != nil {
		return "", LogoutCorrelationGrant{}, err
	}
	var signedOutURL string
	if managedClientID != "" {
		if err := tx.QueryRow(ctx, `SELECT signed_out_url FROM managed_apps WHERE oidc_client_id=$1`, managedClientID).Scan(&signedOutURL); err != nil {
			return "", LogoutCorrelationGrant{}, fmt.Errorf("resolve managed app logout destination: %w", err)
		}
	}
	providerOnly := false
	if browserSessionID == "" {
		var revokedAt *time.Time
		if err := tx.QueryRow(ctx, `SELECT s.id::text,s.revoked_at
			FROM hydra_login_sessions h JOIN sessions s ON s.id=h.browser_session_id
			WHERE h.hydra_session_id=$1 AND s.user_id=$2::uuid
			FOR UPDATE OF s`, expectedHydraSessionID, subjectID).Scan(&browserSessionID, &revokedAt); err != nil {
			return "", LogoutCorrelationGrant{}, fmt.Errorf("find browser for Ory Hydra logout session: %w", err)
		}
		providerOnly = revokedAt != nil
	}
	rows, err := tx.Query(ctx, `SELECT id::text FROM sessions WHERE user_id=$1::uuid AND revoked_at IS NULL ORDER BY id FOR UPDATE`, subjectID)
	if err != nil {
		return "", LogoutCorrelationGrant{}, fmt.Errorf("snapshot active browser sessions: %w", err)
	}
	activeBrowserIDs := []string{}
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			rows.Close()
			return "", LogoutCorrelationGrant{}, fmt.Errorf("scan active browser session: %w", err)
		}
		activeBrowserIDs = append(activeBrowserIDs, sessionID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", LogoutCorrelationGrant{}, fmt.Errorf("list active browser sessions: %w", err)
	}
	if !providerOnly && (len(activeBrowserIDs) == 0 || !slices.Contains(activeBrowserIDs, browserSessionID)) {
		return "", LogoutCorrelationGrant{}, ErrLogoutSessionInactive
	}
	browserIDs, activeIDs := []string{}, []string{}
	if providerOnly {
		browserIDs = []string{expectedHydraSessionID}
		activeIDs = []string{expectedHydraSessionID}
		activeBrowserIDs = []string{}
	} else {
		browserIDs, err = hydraSessionIDsForBrowsers(ctx, tx, []string{browserSessionID})
		if err != nil {
			return "", LogoutCorrelationGrant{}, err
		}
		activeIDs, err = hydraSessionIDsForBrowsers(ctx, tx, activeBrowserIDs)
		if err != nil {
			return "", LogoutCorrelationGrant{}, err
		}
		if expectedHydraSessionID != "" && !slices.Contains(browserIDs, expectedHydraSessionID) {
			return "", LogoutCorrelationGrant{}, fmt.Errorf("Ory Hydra logout session is not correlated with its active browser")
		}
	}
	grant := LogoutCorrelationGrant{ID: grantID, SubjectID: subjectID, BrowserSessionID: browserSessionID, ActiveBrowserSessionIDs: activeBrowserIDs, BrowserHydraSessionIDs: browserIDs, ActiveHydraSessionIDs: activeIDs, ManagedClientID: managedClientID, SignedOutURL: signedOutURL}
	if len(activeIDs) == 0 {
		if err := revokeSessionSnapshot(ctx, tx, activeBrowserIDs, created); err != nil {
			return "", LogoutCorrelationGrant{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return "", LogoutCorrelationGrant{}, fmt.Errorf("commit logout without provider sessions: %w", err)
		}
		return "", grant, nil
	}
	_, err = tx.Exec(ctx, `INSERT INTO logout_correlation_grants
		(id,token_hash,subject_id,browser_session_id,active_browser_session_ids,browser_hydra_session_ids,active_hydra_session_ids,managed_client_id,signed_out_url,created_at,expires_at,cleanup_after)
		VALUES ($1::uuid,$2,$3::uuid,$4::uuid,$5::uuid[],$6,$7,$8,$9,$10,$11,$11)`, grantID, hash[:], subjectID, browserSessionID, activeBrowserIDs, browserIDs, activeIDs, managedClientID, signedOutURL, created, created.Add(LogoutCorrelationLifetime))
	if err != nil {
		return "", LogoutCorrelationGrant{}, fmt.Errorf("create logout correlation grant: %w", err)
	}
	if len(activeBrowserIDs) > 0 {
		if err := revokeSessionSnapshot(ctx, tx, activeBrowserIDs, created); err != nil {
			return "", LogoutCorrelationGrant{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return "", LogoutCorrelationGrant{}, fmt.Errorf("commit logout correlation grant: %w", err)
	}
	return raw, grant, nil
}

func lockActiveUser(ctx context.Context, tx pgx.Tx, userID string) error {
	var locked string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM users WHERE id=$1::uuid AND disabled_at IS NULL FOR UPDATE`, userID).Scan(&locked); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserInactive
		}
		return fmt.Errorf("lock active user: %w", err)
	}
	return nil
}

func hydraSessionIDsForBrowsers(ctx context.Context, tx pgx.Tx, browserSessionIDs []string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT hydra_session_id FROM hydra_login_sessions WHERE browser_session_id=ANY($1::uuid[]) ORDER BY hydra_session_id`, browserSessionIDs)
	if err != nil {
		return nil, fmt.Errorf("snapshot Ory Hydra login sessions: %w", err)
	}
	defer rows.Close()
	sessionIDs := []string{}
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			return nil, fmt.Errorf("scan Ory Hydra login session snapshot: %w", err)
		}
		sessionIDs = append(sessionIDs, sessionID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("snapshot Ory Hydra login sessions: %w", err)
	}
	return sessionIDs, nil
}

func revokeSessionSnapshot(ctx context.Context, tx pgx.Tx, sessionIDs []string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=$2 WHERE id=ANY($1::uuid[]) AND revoked_at IS NULL`, sessionIDs, now.UTC())
	if err != nil {
		return fmt.Errorf("revoke browser session snapshot: %w", err)
	}
	return nil
}

// ConsumeLogoutCorrelationGrant atomically exchanges one unexpired browser
// token for its exact provider-session snapshot. Replays and stale tokens are
// indistinguishable and are rejected.
func (s *Store) ConsumeLogoutCorrelationGrant(ctx context.Context, raw, subjectID string, now time.Time) (LogoutCorrelationGrant, error) {
	if !browserBootstrapTokenPattern.MatchString(raw) || strings.TrimSpace(subjectID) == "" {
		return LogoutCorrelationGrant{}, fmt.Errorf("logout correlation grant is unavailable")
	}
	hash := sha256.Sum256([]byte(raw))
	var grant LogoutCorrelationGrant
	err := s.db(ctx).QueryRow(ctx, `UPDATE logout_correlation_grants
		SET consumed_at=$3,cleanup_after=$3+make_interval(secs => $4)
		WHERE token_hash=$1
		  AND subject_id=$2::uuid
		  AND consumed_at IS NULL
		  AND completed_at IS NULL
		  AND expires_at>$3
		RETURNING id::text,subject_id::text,browser_session_id::text,active_browser_session_ids::text[],browser_hydra_session_ids,active_hydra_session_ids,managed_client_id,signed_out_url,cleanup_attempts`, hash[:], subjectID, now.UTC(), int64(LogoutCompletionLifetime/time.Second)).
		Scan(&grant.ID, &grant.SubjectID, &grant.BrowserSessionID, &grant.ActiveBrowserSessionIDs, &grant.BrowserHydraSessionIDs, &grant.ActiveHydraSessionIDs, &grant.ManagedClientID, &grant.SignedOutURL, &grant.CleanupAttempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return LogoutCorrelationGrant{}, fmt.Errorf("logout correlation grant is unavailable")
	}
	if err != nil {
		return LogoutCorrelationGrant{}, fmt.Errorf("consume logout correlation grant: %w", err)
	}
	return grant, nil
}

// ClaimAbandonedLogoutCorrelationGrant leases one incomplete grant whose
// public provider flow expired or failed. The row remains durable until every
// snapshotted provider session has been revoked successfully.
func (s *Store) ClaimAbandonedLogoutCorrelationGrant(ctx context.Context, now time.Time) (*LogoutCorrelationGrant, error) {
	observed := now.UTC()
	var grant LogoutCorrelationGrant
	err := s.db(ctx).QueryRow(ctx, `WITH candidate AS (
		SELECT id FROM logout_correlation_grants
		WHERE completed_at IS NULL
		  AND cleanup_after<=$1
		  AND (cleanup_claimed_until IS NULL OR cleanup_claimed_until<=$1)
		ORDER BY cleanup_after,id
		FOR UPDATE SKIP LOCKED
		LIMIT 1
	)
	UPDATE logout_correlation_grants item
	SET cleanup_claimed_until=$1+make_interval(secs => $2),cleanup_attempts=cleanup_attempts+1
	FROM candidate
	WHERE item.id=candidate.id
	RETURNING item.id::text,item.subject_id::text,item.browser_session_id::text,item.active_browser_session_ids::text[],item.browser_hydra_session_ids,item.active_hydra_session_ids,item.managed_client_id,item.signed_out_url,item.cleanup_attempts`, observed, int64(logoutCorrelationCleanupLease/time.Second)).
		Scan(&grant.ID, &grant.SubjectID, &grant.BrowserSessionID, &grant.ActiveBrowserSessionIDs, &grant.BrowserHydraSessionIDs, &grant.ActiveHydraSessionIDs, &grant.ManagedClientID, &grant.SignedOutURL, &grant.CleanupAttempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("claim abandoned logout correlation grant: %w", err)
	}
	return &grant, nil
}

// ClaimConsumedLogoutCorrelationGrant leases the consumed grant named by a
// one-time browser token after Hydra has returned from its front-channel flow.
func (s *Store) ClaimConsumedLogoutCorrelationGrant(ctx context.Context, raw string, now time.Time) (*LogoutCorrelationGrant, error) {
	if !browserBootstrapTokenPattern.MatchString(raw) {
		return nil, fmt.Errorf("logout correlation grant is unavailable")
	}
	hash := sha256.Sum256([]byte(raw))
	observed := now.UTC()
	var grant LogoutCorrelationGrant
	err := s.db(ctx).QueryRow(ctx, `UPDATE logout_correlation_grants
		SET cleanup_claimed_until=$2+make_interval(secs => $3),cleanup_attempts=cleanup_attempts+1
		WHERE token_hash=$1
		  AND consumed_at IS NOT NULL
		  AND completed_at IS NULL
		  AND (cleanup_claimed_until IS NULL OR cleanup_claimed_until<=$2)
		RETURNING id::text,subject_id::text,browser_session_id::text,active_browser_session_ids::text[],browser_hydra_session_ids,active_hydra_session_ids,managed_client_id,signed_out_url,cleanup_attempts`, hash[:], observed, int64(logoutCorrelationCleanupLease/time.Second)).
		Scan(&grant.ID, &grant.SubjectID, &grant.BrowserSessionID, &grant.ActiveBrowserSessionIDs, &grant.BrowserHydraSessionIDs, &grant.ActiveHydraSessionIDs, &grant.ManagedClientID, &grant.SignedOutURL, &grant.CleanupAttempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("logout correlation grant is unavailable")
	}
	if err != nil {
		return nil, fmt.Errorf("claim consumed logout correlation grant: %w", err)
	}
	return &grant, nil
}

func (s *Store) CompleteLogoutCorrelationGrant(ctx context.Context, id string, now time.Time) error {
	command, err := s.db(ctx).Exec(ctx, `UPDATE logout_correlation_grants
		SET completed_at=$2,cleanup_claimed_until=NULL,last_error=''
		WHERE id=$1::uuid AND completed_at IS NULL`, id, now.UTC())
	if err != nil {
		return fmt.Errorf("complete logout correlation grant: %w", err)
	}
	if command.RowsAffected() != 1 {
		return fmt.Errorf("logout correlation grant is unavailable")
	}
	return nil
}

func (s *Store) FailLogoutCorrelationGrant(ctx context.Context, id, failure string, retryAt time.Time) error {
	if strings.TrimSpace(failure) == "" {
		failure = "provider logout did not complete"
	}
	command, err := s.db(ctx).Exec(ctx, `UPDATE logout_correlation_grants
		SET cleanup_after=$2,cleanup_claimed_until=NULL,last_error=$3
		WHERE id=$1::uuid AND completed_at IS NULL`, id, retryAt.UTC(), failure)
	if err != nil {
		return fmt.Errorf("schedule logout correlation recovery: %w", err)
	}
	if command.RowsAffected() != 1 {
		return fmt.Errorf("logout correlation grant is unavailable")
	}
	return nil
}

// DeleteCompletedLogoutCorrelationGrants removes bounded batches of old,
// completed evidence. Incomplete rows are never garbage-collected because they
// remain the durable source for provider-session recovery.
func (s *Store) DeleteCompletedLogoutCorrelationGrants(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if limit < 1 || limit > 1000 {
		return 0, fmt.Errorf("logout correlation cleanup limit must be between 1 and 1000")
	}
	command, err := s.db(ctx).Exec(ctx, `WITH expired AS (
		SELECT id FROM logout_correlation_grants
		WHERE completed_at<$1
		ORDER BY completed_at,id
		LIMIT $2
	)
	DELETE FROM logout_correlation_grants item USING expired WHERE item.id=expired.id`, cutoff.UTC(), limit)
	if err != nil {
		return 0, fmt.Errorf("delete completed logout correlation grants: %w", err)
	}
	return command.RowsAffected(), nil
}

func (s *Store) BrowserSessionIDForHydraSession(ctx context.Context, subjectID, hydraSessionID string) (string, error) {
	var browserSessionID string
	err := s.db(ctx).QueryRow(ctx, `SELECT h.browser_session_id::text
		FROM hydra_login_sessions h JOIN sessions s ON s.id=h.browser_session_id
		WHERE h.hydra_session_id=$1 AND s.user_id=$2::uuid`, hydraSessionID, subjectID).Scan(&browserSessionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("Ory Hydra session is not correlated with this subject")
	}
	if err != nil {
		return "", fmt.Errorf("find Ory Hydra browser session: %w", err)
	}
	return browserSessionID, nil
}

func normalizedSessionIDs(sessionIDs []string) ([]string, error) {
	if len(sessionIDs) == 0 {
		return nil, fmt.Errorf("at least one session is required")
	}
	return normalizedOptionalSessionIDs(sessionIDs)
}

func normalizedOptionalSessionIDs(sessionIDs []string) ([]string, error) {
	seen := make(map[string]struct{}, len(sessionIDs))
	normalized := make([]string, 0, len(sessionIDs))
	for _, sessionID := range sessionIDs {
		sessionID = strings.TrimSpace(sessionID)
		if sessionID == "" {
			return nil, fmt.Errorf("session IDs must not be empty")
		}
		if _, exists := seen[sessionID]; exists {
			continue
		}
		seen[sessionID] = struct{}{}
		normalized = append(normalized, sessionID)
	}
	return normalized, nil
}

func (s *Store) HydraLoginSessionIDs(ctx context.Context, browserSessionID string) ([]string, error) {
	rows, err := s.db(ctx).Query(ctx, `SELECT hydra_session_id FROM hydra_login_sessions WHERE browser_session_id=$1::uuid ORDER BY created_at,hydra_session_id`, browserSessionID)
	if err != nil {
		return nil, fmt.Errorf("list Ory Hydra login sessions: %w", err)
	}
	defer rows.Close()
	var sessionIDs []string
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			return nil, fmt.Errorf("scan Ory Hydra login session: %w", err)
		}
		sessionIDs = append(sessionIDs, sessionID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list Ory Hydra login sessions: %w", err)
	}
	return sessionIDs, nil
}

func (s *Store) UserHydraLoginSessionIDs(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db(ctx).Query(ctx, `SELECT DISTINCT h.hydra_session_id
	FROM hydra_login_sessions h JOIN sessions s ON s.id=h.browser_session_id
	WHERE s.user_id=$1::uuid ORDER BY h.hydra_session_id`, userID)
	if err != nil {
		return nil, fmt.Errorf("list user Ory Hydra login sessions: %w", err)
	}
	defer rows.Close()
	var sessionIDs []string
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			return nil, fmt.Errorf("scan user Ory Hydra login session: %w", err)
		}
		sessionIDs = append(sessionIDs, sessionID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list user Ory Hydra login sessions: %w", err)
	}
	return sessionIDs, nil
}

func (s *Store) ActiveUserHydraLoginSessionIDs(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db(ctx).Query(ctx, `SELECT DISTINCT h.hydra_session_id
	FROM hydra_login_sessions h JOIN sessions s ON s.id=h.browser_session_id
	WHERE s.user_id=$1::uuid AND s.revoked_at IS NULL
	ORDER BY h.hydra_session_id`, userID)
	if err != nil {
		return nil, fmt.Errorf("list active user Ory Hydra login sessions: %w", err)
	}
	defer rows.Close()
	var sessionIDs []string
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			return nil, fmt.Errorf("scan active user Ory Hydra login session: %w", err)
		}
		sessionIDs = append(sessionIDs, sessionID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list active user Ory Hydra login sessions: %w", err)
	}
	return sessionIDs, nil
}

// ErrActiveSessionNotFound reports that no unrevoked session matches the
// requested identifier.
var ErrActiveSessionNotFound = errors.New("active session not found")

func (s *Store) RevokeSession(ctx context.Context, id string, now time.Time) error {
	command, err := s.db(ctx).Exec(ctx, `UPDATE sessions SET revoked_at=$2 WHERE id=$1::uuid AND revoked_at IS NULL`, id, now.UTC())
	if err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	if command.RowsAffected() == 0 {
		return ErrActiveSessionNotFound
	}
	return nil
}

// RevokeSessions ends only the browser sessions captured by a logout
// snapshot. Replaying it is safe and cannot revoke sessions created after
// that snapshot.
func (s *Store) RevokeSessions(ctx context.Context, sessionIDs []string, now time.Time) error {
	ids, err := normalizedOptionalSessionIDs(sessionIDs)
	if err != nil {
		return fmt.Errorf("browser sessions: %w", err)
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := s.db(ctx).Exec(ctx, `UPDATE sessions SET revoked_at=$2 WHERE id=ANY($1::uuid[]) AND revoked_at IS NULL`, ids, now.UTC()); err != nil {
		return fmt.Errorf("revoke browser session snapshot: %w", err)
	}
	return nil
}

// ErrSessionNotFound reports that no session matches the requested
// identifier.
var ErrSessionNotFound = errors.New("session not found")

func (s *Store) SessionUserID(ctx context.Context, id string) (string, error) {
	var userID string
	err := s.db(ctx).QueryRow(ctx, `SELECT user_id::text FROM sessions WHERE id=$1::uuid`, id).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrSessionNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read session user: %w", err)
	}
	return userID, nil
}

// UserIDByEmail resolves an account's identifier from its email address so an
// operator can reset a user's sessions without first looking up the internal
// identifier. Matching is case-insensitive.
func (s *Store) UserIDByEmail(ctx context.Context, email string) (string, error) {
	var userID string
	// Addresses are stored lowercase, so the unique index answers this.
	err := s.db(ctx).QueryRow(ctx, `SELECT id::text FROM users WHERE email=lower(btrim($1))`, email).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrUserNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read user by email: %w", err)
	}
	return userID, nil
}
func (s *Store) RevokeUserSessions(ctx context.Context, userID string, now time.Time) error {
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin user session revocation: %w", err)
	}
	defer tx.Rollback(ctx)
	if err := lockActiveUser(ctx, tx, userID); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id::text FROM sessions WHERE user_id=$1::uuid AND revoked_at IS NULL ORDER BY id FOR UPDATE`, userID)
	if err != nil {
		return fmt.Errorf("snapshot user sessions for revocation: %w", err)
	}
	var sessionIDs []string
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			rows.Close()
			return fmt.Errorf("scan user session for revocation: %w", err)
		}
		sessionIDs = append(sessionIDs, sessionID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("snapshot user sessions for revocation: %w", err)
	}
	if err := revokeSessionSnapshot(ctx, tx, sessionIDs, now); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit user session revocation: %w", err)
	}
	return nil
}
func (s *Store) CountActiveSessions(ctx context.Context, now time.Time) (int, error) {
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return 0, err
	}
	var n int
	err = s.db(ctx).QueryRow(ctx, `SELECT count(*) FROM sessions WHERE revoked_at IS NULL AND expires_at>$1 AND last_seen_at>$2`, now.UTC(), now.UTC().Add(-policy.BrowserIdleTimeout)).Scan(&n)
	return n, err
}
func nullable(v string) any {
	if v == "" {
		return nil
	}
	return v
}
func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return hex.EncodeToString(b), nil
}
func randomUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// truncateUTF8 bounds value to limit bytes without splitting a character, so
// the result is always valid UTF-8 that PostgreSQL and JSON accept unchanged.
func truncateUTF8(value string, limit int) string {
	value = strings.ToValidUTF8(value, "\uFFFD")
	if len(value) <= limit {
		return value
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}
