package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrDuplicate = errors.New("duplicate")
)

// Repository 是 web 層使用的資料存取介面（MySQL 為正式實作，Memory 供測試）。
type Repository interface {
	CreateUser(ctx context.Context, username, hash string) (int64, error)
	UserByUsername(ctx context.Context, username string) (*User, error)
	UserByID(ctx context.Context, id int64) (*User, error)
	RegisterLoginFailure(ctx context.Context, userID int64, maxFails int, lockFor time.Duration) error
	ResetLoginFailures(ctx context.Context, userID int64) error
	ConsumeTOTPStep(ctx context.Context, userID, step int64) (bool, error)
	EnableTOTP(ctx context.Context, userID int64, secretEnc []byte, step int64, recoveryHashes []string) error
	UseRecoveryCode(ctx context.Context, userID int64, hash string) (bool, error)
	RemainingRecoveryCodes(ctx context.Context, userID int64) (int, error)

	CreateSession(ctx context.Context, sess *Session) error
	GetSession(ctx context.Context, id string) (*Session, error)
	DeleteSession(ctx context.Context, id string) error
	IncMFAAttempts(ctx context.Context, id string) (int, error)
	SetPendingSecret(ctx context.Context, id string, enc []byte) error

	Audit(ctx context.Context, userID int64, username, ip, event string)
	Cleanup(ctx context.Context)
}

type User struct {
	ID            int64
	Username      string
	PasswordHash  string
	TOTPSecretEnc []byte
	TOTPEnabled   bool
	TOTPLastStep  int64
	FailedLogins  int
	LockedUntil   sql.NullTime
}

func (u *User) Locked(t time.Time) bool {
	return u.LockedUntil.Valid && u.LockedUntil.Time.After(t)
}

const (
	StateAnon          = "anon"
	StateMFAPending    = "mfa_pending"
	StateAuthenticated = "authenticated"
)

type Session struct {
	ID               string // SHA-256(token)
	UserID           sql.NullInt64
	State            string
	CSRFToken        string
	MFAAttempts      int
	PendingSecretEnc []byte
	ExpiresAt        time.Time
}
