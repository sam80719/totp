package store

import (
	"context"
	"sync"
	"time"
)

// Memory 是 Repository 的記憶體實作，給測試使用（行為與 MySQL 版一致）。
type Memory struct {
	mu       sync.Mutex
	nextID   int64
	users    map[int64]*User
	byName   map[string]int64
	recovery map[int64]map[string]bool // userID -> hash -> used
	sessions map[string]*Session
	Events   []string
}

var _ Repository = (*Memory)(nil)

func NewMemory() *Memory {
	return &Memory{
		users:    map[int64]*User{},
		byName:   map[string]int64{},
		recovery: map[int64]map[string]bool{},
		sessions: map[string]*Session{},
	}
}

func (m *Memory) CreateUser(_ context.Context, username, hash string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.byName[username]; ok {
		return 0, ErrDuplicate
	}
	m.nextID++
	m.users[m.nextID] = &User{ID: m.nextID, Username: username, PasswordHash: hash}
	m.byName[username] = m.nextID
	return m.nextID, nil
}

func (m *Memory) get(id int64) (*User, error) {
	u, ok := m.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *u
	return &cp, nil
}

func (m *Memory) UserByUsername(_ context.Context, username string) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byName[username]
	if !ok {
		return nil, ErrNotFound
	}
	return m.get(id)
}

func (m *Memory) UserByID(_ context.Context, id int64) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.get(id)
}

func (m *Memory) RegisterLoginFailure(_ context.Context, userID int64, maxFails int, lockFor time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[userID]
	if u.FailedLogins+1 >= maxFails {
		u.LockedUntil.Time, u.LockedUntil.Valid = now().Add(lockFor), true
		u.FailedLogins = 0
	} else {
		u.FailedLogins++
	}
	return nil
}

func (m *Memory) ResetLoginFailures(_ context.Context, userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[userID]
	u.FailedLogins = 0
	u.LockedUntil.Valid = false
	return nil
}

func (m *Memory) ConsumeTOTPStep(_ context.Context, userID, step int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[userID]
	if u.TOTPLastStep >= step {
		return false, nil
	}
	u.TOTPLastStep = step
	return true, nil
}

func (m *Memory) EnableTOTP(_ context.Context, userID int64, secretEnc []byte, step int64, hashes []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[userID]
	if u.TOTPEnabled {
		return ErrDuplicate
	}
	u.TOTPSecretEnc, u.TOTPEnabled, u.TOTPLastStep = secretEnc, true, step
	codes := map[string]bool{}
	for _, h := range hashes {
		codes[h] = false
	}
	m.recovery[userID] = codes
	return nil
}

func (m *Memory) UseRecoveryCode(_ context.Context, userID int64, hash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	used, ok := m.recovery[userID][hash]
	if !ok || used {
		return false, nil
	}
	m.recovery[userID][hash] = true
	return true, nil
}

func (m *Memory) RemainingRecoveryCodes(_ context.Context, userID int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, used := range m.recovery[userID] {
		if !used {
			n++
		}
	}
	return n, nil
}

func (m *Memory) CreateSession(_ context.Context, s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *s
	m.sessions[s.ID] = &cp
	return nil
}

func (m *Memory) GetSession(_ context.Context, id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok || !s.ExpiresAt.After(now()) {
		return nil, ErrNotFound
	}
	cp := *s
	return &cp, nil
}

func (m *Memory) DeleteSession(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	return nil
}

func (m *Memory) IncMFAAttempts(_ context.Context, id string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return 0, ErrNotFound
	}
	s.MFAAttempts++
	return s.MFAAttempts, nil
}

func (m *Memory) SetPendingSecret(_ context.Context, id string, enc []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[id]; ok {
		s.PendingSecretEnc = enc
	}
	return nil
}

func (m *Memory) Audit(_ context.Context, _ int64, _, _, event string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Events = append(m.Events, event)
}

func (m *Memory) Cleanup(context.Context) {}

// MemoryCaptcha 實作 captcha.Store，供測試使用；Peek 可讀出答案。
type MemoryCaptcha struct {
	mu sync.Mutex
	m  map[string][]byte
}

func NewMemoryCaptcha() *MemoryCaptcha { return &MemoryCaptcha{m: map[string][]byte{}} }

func (c *MemoryCaptcha) Set(id string, digits []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[id] = digits
}

func (c *MemoryCaptcha) Get(id string, clear bool) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.m[id]
	if clear {
		delete(c.m, id)
	}
	return d
}

// Peek 回傳答案字串（例如 "482910"）而不作廢。
func (c *MemoryCaptcha) Peek(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := make([]byte, len(c.m[id]))
	for i, d := range c.m[id] {
		b[i] = '0' + d
	}
	return string(b)
}
