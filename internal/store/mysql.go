package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/go-sql-driver/mysql"
)

// MySQL 是 Repository 的 MySQL 實作。
type MySQL struct{ DB *sql.DB }

func NewMySQL(db *sql.DB) *MySQL { return &MySQL{DB: db} }

var _ Repository = (*MySQL)(nil)

func now() time.Time { return time.Now().UTC().Truncate(time.Second) }

// ======================= Users =======================

func (s *MySQL) CreateUser(ctx context.Context, username, hash string) (int64, error) {
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO users (username, password_hash) VALUES (?, ?)`, username, hash)
	if err != nil {
		var me *mysql.MySQLError
		if errors.As(err, &me) && me.Number == 1062 {
			return 0, ErrDuplicate
		}
		return 0, err
	}
	return res.LastInsertId()
}

const userCols = `id, username, password_hash, totp_secret_enc, totp_enabled, totp_last_step, failed_logins, locked_until`

func scanUser(row *sql.Row) (*User, error) {
	u := &User{}
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.TOTPSecretEnc, &u.TOTPEnabled,
		&u.TOTPLastStep, &u.FailedLogins, &u.LockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (s *MySQL) UserByUsername(ctx context.Context, username string) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE username = ?`, username))
}

func (s *MySQL) UserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

// RegisterLoginFailure 累加失敗次數；達到 maxFails 時鎖定帳號 lockFor 並歸零計數。
func (s *MySQL) RegisterLoginFailure(ctx context.Context, userID int64, maxFails int, lockFor time.Duration) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE users SET
		  locked_until  = IF(failed_logins + 1 >= ?, ?, locked_until),
		  failed_logins = IF(failed_logins + 1 >= ?, 0, failed_logins + 1)
		WHERE id = ?`, maxFails, now().Add(lockFor), maxFails, userID)
	return err
}

func (s *MySQL) ResetLoginFailures(ctx context.Context, userID int64) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?`, userID)
	return err
}

// ConsumeTOTPStep 以條件式 UPDATE 原子地推進 totp_last_step；
// 若另一個請求已用過同一 step（或更新的），回傳 false。
func (s *MySQL) ConsumeTOTPStep(ctx context.Context, userID, step int64) (bool, error) {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?`, step, userID, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// EnableTOTP 綁定完成：寫入加密 secret、啟用、寫入救援碼（同一個交易）。
func (s *MySQL) EnableTOTP(ctx context.Context, userID int64, secretEnc []byte, step int64, recoveryHashes []string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE users SET totp_secret_enc = ?, totp_enabled = 1, totp_last_step = ?
		WHERE id = ? AND totp_enabled = 0`, secretEnc, step, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("totp already enabled")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, h := range recoveryHashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)`, userID, h); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UseRecoveryCode 將一組未使用的救援碼標記為已用；成功回傳 true。
func (s *MySQL) UseRecoveryCode(ctx context.Context, userID int64, hash string) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `
		UPDATE recovery_codes SET used_at = ?
		WHERE user_id = ? AND code_hash = ? AND used_at IS NULL
		LIMIT 1`, now(), userID, hash)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *MySQL) RemainingRecoveryCodes(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}

// ======================= Sessions =======================

func (s *MySQL) CreateSession(ctx context.Context, sess *Session) error {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, state, csrf_token, mfa_attempts, pending_secret_enc, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.UserID, sess.State, sess.CSRFToken, sess.MFAAttempts, sess.PendingSecretEnc, sess.ExpiresAt)
	return err
}

func (s *MySQL) GetSession(ctx context.Context, id string) (*Session, error) {
	sess := &Session{}
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, user_id, state, csrf_token, mfa_attempts, pending_secret_enc, expires_at
		FROM sessions WHERE id = ? AND expires_at > ?`, id, now()).
		Scan(&sess.ID, &sess.UserID, &sess.State, &sess.CSRFToken, &sess.MFAAttempts,
			&sess.PendingSecretEnc, &sess.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return sess, err
}

func (s *MySQL) DeleteSession(ctx context.Context, id string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	return err
}

func (s *MySQL) IncMFAAttempts(ctx context.Context, id string) (int, error) {
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE sessions SET mfa_attempts = mfa_attempts + 1 WHERE id = ?`, id); err != nil {
		return 0, err
	}
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT mfa_attempts FROM sessions WHERE id = ?`, id).Scan(&n)
	return n, err
}

func (s *MySQL) SetPendingSecret(ctx context.Context, id string, enc []byte) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE sessions SET pending_secret_enc = ? WHERE id = ?`, enc, id)
	return err
}

// ======================= Captcha store =======================
// 實作 github.com/dchest/captcha 的 Store 介面，驗證碼存在 MySQL。

type CaptchaStore struct {
	DB  *sql.DB
	TTL time.Duration
}

func (c *CaptchaStore) Set(id string, digits []byte) {
	_, _ = c.DB.Exec(`
		INSERT INTO captchas (id, digits, expires_at) VALUES (?, ?, ?)
		ON DUPLICATE KEY UPDATE digits = VALUES(digits), expires_at = VALUES(expires_at)`,
		id, digits, now().Add(c.TTL))
}

func (c *CaptchaStore) Get(id string, clear bool) []byte {
	var digits []byte
	err := c.DB.QueryRow(`SELECT digits FROM captchas WHERE id = ? AND expires_at > ?`, id, now()).Scan(&digits)
	if clear {
		// 不論對錯都刪除：每個 captcha 只能驗證一次
		_, _ = c.DB.Exec(`DELETE FROM captchas WHERE id = ?`, id)
	}
	if err != nil {
		return nil
	}
	return digits
}

// ======================= Audit / Cleanup =======================

func (s *MySQL) Audit(ctx context.Context, userID int64, username, ip, event string) {
	var uid sql.NullInt64
	if userID > 0 {
		uid = sql.NullInt64{Int64: userID, Valid: true}
	}
	if len(username) > 64 {
		username = username[:64]
	}
	_, _ = s.DB.ExecContext(ctx,
		`INSERT INTO login_audit (user_id, username, ip, event) VALUES (?, ?, ?, ?)`, uid, username, ip, event)
}

func (s *MySQL) Cleanup(ctx context.Context) {
	t := now()
	_, _ = s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, t)
	_, _ = s.DB.ExecContext(ctx, `DELETE FROM captchas WHERE expires_at <= ?`, t)
}
