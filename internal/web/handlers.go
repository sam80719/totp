package web

import (
	"errors"
	"html/template"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dchest/captcha"

	"totp-login/internal/mfa"
	"totp-login/internal/security"
	"totp-login/internal/store"
)

var (
	usernameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,32}$`)
	digits6Re  = regexp.MustCompile(`^[0-9]{6}$`)
)

// 只接受固定的 flash key，避免把使用者輸入反射到頁面上。
var flashMessages = map[string]string{
	"registered": "註冊成功！請登入，首次登入會引導你綁定 Authenticator App。",
	"logged_out": "你已登出。",
	"mfa_locked": "驗證碼錯誤次數過多，請重新登入。",
	"expired":    "登入流程已逾時，請重新登入。",
}

func flash(r *http.Request) string { return flashMessages[r.URL.Query().Get("m")] }

// ======================= Index =======================

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	switch {
	case sess != nil && sess.State == store.StateAuthenticated:
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
	case sess != nil && sess.State == store.StateMFAPending:
		http.Redirect(w, r, "/mfa/verify", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	}
}

// ======================= Register =======================

func (s *Server) handleRegisterPage(w http.ResponseWriter, r *http.Request) {
	sess, err := s.ensureSession(w, r)
	if err != nil {
		serverError(w, err)
		return
	}
	if sess.State == store.StateAuthenticated {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	s.render(w, "register.html", http.StatusOK, pageData{
		Title: "註冊", CSRF: sess.CSRFToken, CaptchaID: captcha.NewLen(captchaLen),
	})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	if !checkCSRF(r, sess) {
		http.Error(w, "CSRF 驗證失敗，請重新整理頁面", http.StatusForbidden)
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	confirm := r.PostFormValue("password_confirm")

	fail := func(msg string) {
		s.render(w, "register.html", http.StatusBadRequest, pageData{
			Title: "註冊", CSRF: sess.CSRFToken, CaptchaID: captcha.NewLen(captchaLen),
			Error: msg, Username: username,
		})
	}

	// 1) 先驗 captcha，未通過就不做任何其他處理
	if !captcha.VerifyString(r.PostFormValue("captcha_id"), r.PostFormValue("captcha")) {
		fail("圖形驗證碼錯誤")
		return
	}
	// 2) 欄位檢查
	if !usernameRe.MatchString(username) {
		fail("帳號需為 3–32 個英數字或 _ . -")
		return
	}
	if n := utf8.RuneCountInString(password); n < 8 || len(password) > 72 {
		fail("密碼長度需為 8–72 字元")
		return
	}
	if password != confirm {
		fail("兩次輸入的密碼不一致")
		return
	}
	// 3) 建立帳號
	hash, err := security.HashPassword(password)
	if err != nil {
		serverError(w, err)
		return
	}
	id, err := s.store.CreateUser(r.Context(), username, hash)
	if errors.Is(err, store.ErrDuplicate) {
		fail("此帳號已被使用")
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	s.store.Audit(r.Context(), id, username, clientIP(r), "register")
	http.Redirect(w, r, "/login?m=registered", http.StatusSeeOther)
}

// ======================= Login（第一階段：captcha + 帳密） =======================

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	sess, err := s.ensureSession(w, r)
	if err != nil {
		serverError(w, err)
		return
	}
	if sess.State == store.StateAuthenticated {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	s.render(w, "login.html", http.StatusOK, pageData{
		Title: "登入", CSRF: sess.CSRFToken, CaptchaID: captcha.NewLen(captchaLen), Flash: flash(r),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	if !checkCSRF(r, sess) {
		http.Error(w, "CSRF 驗證失敗，請重新整理頁面", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	ip := clientIP(r)
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")

	fail := func(msg string) {
		s.render(w, "login.html", http.StatusUnauthorized, pageData{
			Title: "登入", CSRF: sess.CSRFToken, CaptchaID: captcha.NewLen(captchaLen),
			Error: msg, Username: username,
		})
	}
	const genericErr = "帳號或密碼錯誤"

	// Step 1: captcha（一次性，不論對錯都會作廢）
	if !captcha.VerifyString(r.PostFormValue("captcha_id"), r.PostFormValue("captcha")) {
		s.store.Audit(ctx, 0, username, ip, "captcha_fail")
		fail("圖形驗證碼錯誤")
		return
	}

	// Step 2: 帳號密碼
	user, err := s.store.UserByUsername(ctx, username)
	if errors.Is(err, store.ErrNotFound) {
		security.CheckPassword(security.DummyHash, password) // 讓回應時間一致，防帳號列舉
		s.store.Audit(ctx, 0, username, ip, "login_fail_nouser")
		fail(genericErr)
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	pwOK := security.CheckPassword(user.PasswordHash, password)
	if user.Locked(time.Now().UTC()) {
		s.store.Audit(ctx, user.ID, username, ip, "login_locked")
		fail("登入失敗次數過多，帳號已暫時鎖定，請 15 分鐘後再試")
		return
	}
	if !pwOK {
		if err := s.store.RegisterLoginFailure(ctx, user.ID, maxLoginFails, lockDuration); err != nil {
			serverError(w, err)
			return
		}
		s.store.Audit(ctx, user.ID, username, ip, "login_fail_password")
		fail(genericErr)
		return
	}

	// 帳密正確 → 進入 mfa_pending 狀態（換新的 session id），尚未登入成功
	_ = s.store.ResetLoginFailures(ctx, user.ID)
	if _, err := s.rotateSession(w, r, sess, store.StateMFAPending, user.ID, mfaPendingTTL); err != nil {
		serverError(w, err)
		return
	}
	s.store.Audit(ctx, user.ID, username, ip, "password_ok")
	if user.TOTPEnabled {
		http.Redirect(w, r, "/mfa/verify", http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/mfa/setup", http.StatusSeeOther)
	}
}

// ======================= MFA（第二階段：TOTP） =======================

// pendingUser 確認目前 session 處於「帳密已通過、等待 MFA」的狀態。
func (s *Server) pendingUser(w http.ResponseWriter, r *http.Request) (*store.Session, *store.User, bool) {
	sess := s.currentSession(r)
	if sess == nil || sess.State != store.StateMFAPending || !sess.UserID.Valid {
		if sess != nil && sess.State == store.StateAuthenticated {
			http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		} else {
			http.Redirect(w, r, "/login?m=expired", http.StatusSeeOther)
		}
		return nil, nil, false
	}
	user, err := s.store.UserByID(r.Context(), sess.UserID.Int64)
	if err != nil {
		s.destroySession(w, r, sess)
		http.Redirect(w, r, "/login?m=expired", http.StatusSeeOther)
		return nil, nil, false
	}
	return sess, user, true
}

// mfaFailed 累計失敗次數；超過上限就作廢整個 session，必須從 captcha+密碼重來。
func (s *Server) mfaFailed(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User, event string) (locked bool) {
	s.store.Audit(r.Context(), user.ID, user.Username, clientIP(r), event)
	n, err := s.store.IncMFAAttempts(r.Context(), sess.ID)
	if err != nil || n >= maxMFAAttempt {
		s.destroySession(w, r, sess)
		http.Redirect(w, r, "/login?m=mfa_locked", http.StatusSeeOther)
		return true
	}
	return false
}

// ---- 首次綁定 ----

func (s *Server) setupView(w http.ResponseWriter, sess *store.Session, user *store.User, secret string, status int, errMsg string) {
	qr, err := mfa.QRCodeDataURI(s.opts.Issuer, user.Username, secret)
	if err != nil {
		serverError(w, err)
		return
	}
	s.render(w, "mfa_setup.html", status, pageData{
		Title: "綁定雙因子驗證", CSRF: sess.CSRFToken, Error: errMsg, Username: user.Username,
		Data: map[string]any{
			"QR":     template.URL(qr), // 自己產生的 data URI，標記為安全
			"Secret": groupSecret(secret),
		},
	})
}

func (s *Server) handleMFASetupPage(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.pendingUser(w, r)
	if !ok {
		return
	}
	if user.TOTPEnabled { // 已綁定者不得重新綁定（否則可繞過 MFA）
		http.Redirect(w, r, "/mfa/verify", http.StatusSeeOther)
		return
	}
	var secret string
	if sess.PendingSecretEnc == nil {
		var err error
		if secret, err = mfa.NewSecret(); err != nil {
			serverError(w, err)
			return
		}
		enc, err := s.cipher.Encrypt([]byte(secret))
		if err != nil {
			serverError(w, err)
			return
		}
		if err := s.store.SetPendingSecret(r.Context(), sess.ID, enc); err != nil {
			serverError(w, err)
			return
		}
	} else {
		plain, err := s.cipher.Decrypt(sess.PendingSecretEnc)
		if err != nil {
			serverError(w, err)
			return
		}
		secret = string(plain)
	}
	s.setupView(w, sess, user, secret, http.StatusOK, "")
}

func (s *Server) handleMFASetup(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.pendingUser(w, r)
	if !ok {
		return
	}
	if !checkCSRF(r, sess) {
		http.Error(w, "CSRF 驗證失敗，請重新整理頁面", http.StatusForbidden)
		return
	}
	if user.TOTPEnabled || sess.PendingSecretEnc == nil {
		http.Redirect(w, r, "/mfa/setup", http.StatusSeeOther)
		return
	}
	plain, err := s.cipher.Decrypt(sess.PendingSecretEnc)
	if err != nil {
		serverError(w, err)
		return
	}
	secret := string(plain)
	code := strings.TrimSpace(r.PostFormValue("code"))

	step, valid := mfa.Verify(secret, code, 0, time.Now())
	if !valid {
		if s.mfaFailed(w, r, sess, user, "mfa_setup_fail") {
			return
		}
		s.setupView(w, sess, user, secret, http.StatusUnauthorized, "驗證碼錯誤，請確認手機時間正確後再試一次")
		return
	}

	codes := make([]string, recoveryCount)
	hashes := make([]string, recoveryCount)
	for i := range codes {
		codes[i] = security.NewRecoveryCode()
		hashes[i] = security.SHA256Hex(security.NormalizeRecoveryCode(codes[i]))
	}
	if err := s.store.EnableTOTP(r.Context(), user.ID, sess.PendingSecretEnc, step, hashes); err != nil {
		serverError(w, err)
		return
	}
	newSess, err := s.rotateSession(w, r, sess, store.StateAuthenticated, user.ID, authTTL)
	if err != nil {
		serverError(w, err)
		return
	}
	s.store.Audit(r.Context(), user.ID, user.Username, clientIP(r), "mfa_enrolled")
	// 救援碼只顯示這一次
	s.render(w, "recovery_codes.html", http.StatusOK, pageData{
		Title: "救援碼", CSRF: newSess.CSRFToken, Username: user.Username,
		Data: map[string]any{"Codes": codes},
	})
}

// ---- 每次登入驗證 ----

func (s *Server) handleMFAVerifyPage(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.pendingUser(w, r)
	if !ok {
		return
	}
	if !user.TOTPEnabled {
		http.Redirect(w, r, "/mfa/setup", http.StatusSeeOther)
		return
	}
	s.render(w, "mfa_verify.html", http.StatusOK, pageData{
		Title: "雙因子驗證", CSRF: sess.CSRFToken, Username: user.Username,
	})
}

func (s *Server) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.pendingUser(w, r)
	if !ok {
		return
	}
	if !checkCSRF(r, sess) {
		http.Error(w, "CSRF 驗證失敗，請重新整理頁面", http.StatusForbidden)
		return
	}
	if !user.TOTPEnabled {
		http.Redirect(w, r, "/mfa/setup", http.StatusSeeOther)
		return
	}
	ctx := r.Context()
	input := strings.TrimSpace(r.PostFormValue("code"))
	method := ""

	if digits6Re.MatchString(input) {
		plain, err := s.cipher.Decrypt(user.TOTPSecretEnc)
		if err != nil {
			serverError(w, err)
			return
		}
		if step, valid := mfa.Verify(string(plain), input, user.TOTPLastStep, time.Now()); valid {
			// 原子更新 last_step，兩個並發請求用同一組碼只有一個會成功
			consumed, err := s.store.ConsumeTOTPStep(ctx, user.ID, step)
			if err != nil {
				serverError(w, err)
				return
			}
			if consumed {
				method = "totp"
			}
		}
	} else if input != "" {
		used, err := s.store.UseRecoveryCode(ctx, user.ID, security.SHA256Hex(security.NormalizeRecoveryCode(input)))
		if err != nil {
			serverError(w, err)
			return
		}
		if used {
			method = "recovery_code"
		}
	}

	if method == "" {
		if s.mfaFailed(w, r, sess, user, "mfa_fail") {
			return
		}
		s.render(w, "mfa_verify.html", http.StatusUnauthorized, pageData{
			Title: "雙因子驗證", CSRF: sess.CSRFToken, Username: user.Username,
			Error: "驗證碼錯誤或已使用過",
		})
		return
	}

	if _, err := s.rotateSession(w, r, sess, store.StateAuthenticated, user.ID, authTTL); err != nil {
		serverError(w, err)
		return
	}
	s.store.Audit(ctx, user.ID, user.Username, clientIP(r), "login_success_"+method)
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

// ======================= 登入後 =======================

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	if sess == nil || sess.State != store.StateAuthenticated || !sess.UserID.Valid {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	user, err := s.store.UserByID(r.Context(), sess.UserID.Int64)
	if err != nil {
		s.destroySession(w, r, sess)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	remaining, _ := s.store.RemainingRecoveryCodes(r.Context(), user.ID)
	s.render(w, "dashboard.html", http.StatusOK, pageData{
		Title: "會員中心", CSRF: sess.CSRFToken, Username: user.Username,
		Data: map[string]any{"Remaining": remaining},
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	if !checkCSRF(r, sess) {
		http.Error(w, "CSRF 驗證失敗", http.StatusForbidden)
		return
	}
	s.destroySession(w, r, sess)
	http.Redirect(w, r, "/login?m=logged_out", http.StatusSeeOther)
}

func groupSecret(s string) string {
	var b strings.Builder
	for i, c := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(c)
	}
	return b.String()
}
