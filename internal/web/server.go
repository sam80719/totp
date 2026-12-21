package web

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/dchest/captcha"

	"totp-login/internal/security"
	"totp-login/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/*
var staticFS embed.FS

const (
	cookieName = "sid"

	anonTTL       = 30 * time.Minute
	mfaPendingTTL = 5 * time.Minute // 密碼通過後，必須在 5 分鐘內完成 TOTP
	authTTL       = 8 * time.Hour

	maxLoginFails = 5
	lockDuration  = 15 * time.Minute
	maxMFAAttempt = 5
	captchaLen    = 6
	recoveryCount = 8
)

type Options struct {
	Issuer       string
	CookieSecure bool
	RatePerMin   int // 每 IP 每分鐘允許的敏感 POST 次數，0 = 預設 10
}

type Server struct {
	store   store.Repository
	cipher  *security.Cipher
	opts    Options
	tmpl    map[string]*template.Template
	limiter *ipLimiter
}

// New 建立 HTTP server。repo 為資料存取層，captchaStore 為驗證碼儲存（皆可替換成記憶體版做測試）。
func New(repo store.Repository, captchaStore captcha.Store, c *security.Cipher, opts Options) (*Server, error) {
	captcha.SetCustomStore(captchaStore)

	s := &Server{
		store:  repo,
		cipher: c,
		opts:   opts,
		tmpl:   map[string]*template.Template{},
	}
	if opts.RatePerMin <= 0 {
		opts.RatePerMin = 10
	}
	s.limiter = newIPLimiter(opts.RatePerMin, time.Minute)
	pages, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, p := range pages {
		name := p[len("templates/"):]
		if name == "layout.html" {
			continue
		}
		t, err := template.ParseFS(templateFS, "templates/layout.html", p)
		if err != nil {
			return nil, err
		}
		s.tmpl[name] = t
	}
	return s, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.Handle("GET /captcha/", captcha.Server(240, 80))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /register", s.handleRegisterPage)
	mux.HandleFunc("POST /register", s.limit(s.handleRegister))
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.limit(s.handleLogin))
	mux.HandleFunc("GET /mfa/setup", s.handleMFASetupPage)
	mux.HandleFunc("POST /mfa/setup", s.limit(s.handleMFASetup))
	mux.HandleFunc("GET /mfa/verify", s.handleMFAVerifyPage)
	mux.HandleFunc("POST /mfa/verify", s.limit(s.handleMFAVerify))
	mux.HandleFunc("GET /dashboard", s.handleDashboard)
	mux.HandleFunc("POST /logout", s.handleLogout)

	return securityHeaders(mux)
}

// StartCleanup 定期清除過期的 session 與 captcha。
func (s *Server) StartCleanup(ctx context.Context) {
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.store.Cleanup(ctx)
				s.limiter.gc()
			}
		}
	}()
}

// ======================= Session helpers =======================

// currentSession 讀取 cookie 對應的有效 session；沒有則回傳 nil。
func (s *Server) currentSession(r *http.Request) *store.Session {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	sess, err := s.store.GetSession(r.Context(), security.SHA256Hex(c.Value))
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			log.Printf("get session: %v", err)
		}
		return nil
	}
	return sess
}

// ensureSession 確保有 session（未登入者給 anon session，用來承載 CSRF token）。
func (s *Server) ensureSession(w http.ResponseWriter, r *http.Request) (*store.Session, error) {
	if sess := s.currentSession(r); sess != nil {
		return sess, nil
	}
	return s.newSession(w, r, store.StateAnon, 0, anonTTL)
}

// newSession 建立新 session 並發新 cookie。狀態轉換時呼叫，可防 session fixation。
func (s *Server) newSession(w http.ResponseWriter, r *http.Request, state string, userID int64, ttl time.Duration) (*store.Session, error) {
	token := security.RandomHex(32)
	sess := &store.Session{
		ID:        security.SHA256Hex(token),
		State:     state,
		CSRFToken: security.RandomHex(32),
		ExpiresAt: time.Now().UTC().Add(ttl).Truncate(time.Second),
	}
	if userID > 0 {
		sess.UserID = sql.NullInt64{Int64: userID, Valid: true}
	}
	if err := s.store.CreateSession(r.Context(), sess); err != nil {
		return nil, err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.opts.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl.Seconds()),
	})
	return sess, nil
}

// rotateSession 刪除舊 session、建立新狀態的 session。
func (s *Server) rotateSession(w http.ResponseWriter, r *http.Request, old *store.Session, state string, userID int64, ttl time.Duration) (*store.Session, error) {
	if old != nil {
		_ = s.store.DeleteSession(r.Context(), old.ID)
	}
	return s.newSession(w, r, state, userID, ttl)
}

func (s *Server) destroySession(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	if sess != nil {
		_ = s.store.DeleteSession(r.Context(), sess.ID)
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.opts.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
}

// ======================= Rendering =======================

type pageData struct {
	Title     string
	CSRF      string
	Error     string
	Flash     string
	CaptchaID string
	Username  string
	Data      map[string]any
}

func (s *Server) render(w http.ResponseWriter, name string, status int, d pageData) {
	t, ok := s.tmpl[name]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := t.ExecuteTemplate(w, "layout", d); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

func serverError(w http.ResponseWriter, err error) {
	log.Printf("internal error: %v", err)
	http.Error(w, "系統錯誤，請稍後再試", http.StatusInternalServerError)
}

// ======================= Middleware =======================

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) limit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.limiter.allow(clientIP(r)) {
			http.Error(w, "請求過於頻繁，請稍後再試", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

// checkCSRF 比對表單中的 csrf_token 與 session 內的值。
func checkCSRF(r *http.Request, sess *store.Session) bool {
	if sess == nil {
		return false
	}
	got := r.PostFormValue("csrf_token")
	return got != "" && security.ConstantTimeEqual(got, sess.CSRFToken)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ipLimiter：簡單的 token bucket，每個 IP 一個桶。
type ipLimiter struct {
	mu       sync.Mutex
	capacity float64
	refill   float64 // tokens per second
	m        map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newIPLimiter(perWindow int, window time.Duration) *ipLimiter {
	return &ipLimiter{
		capacity: float64(perWindow),
		refill:   float64(perWindow) / window.Seconds(),
		m:        map[string]*bucket{},
	}
}

func (l *ipLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b, ok := l.m[ip]
	if !ok {
		b = &bucket{tokens: l.capacity, last: now}
		l.m[ip] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.refill
	if b.tokens > l.capacity {
		b.tokens = l.capacity
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *ipLimiter) gc() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip, b := range l.m {
		if time.Since(b.last) > 10*time.Minute {
			delete(l.m, ip)
		}
	}
}
